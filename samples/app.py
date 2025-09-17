from flask import Flask, request, render_template, send_file
import os
import tempfile
import yara
import traceback
import logging
from datetime import datetime

# --- Cấu hình logging ---
log_filename = f"log_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_filename),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# --- Cấu hình Flask ---
app = Flask(__name__)
ALLOWED_EXTENSIONS = {'bin'}
YARA_RULE_FILE = 'detect_malware.yar'

# --- Hàm tiện ích ---
def allowed_file(filename):
    """Kiểm tra xem file có đuôi mở rộng được cho phép hay không."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- Hàm phân tích ---
def run_binwalk_analysis(file_path):
    """Chạy binwalk trên file và trả về kết quả."""
    if not os.path.exists(file_path):
        logger.error(f"File không tồn tại: {file_path}")
        return {'error': 'File không tồn tại để phân tích.'}
    
    output_str = ""
    try:
        from binwalk.api import Binwalk
        bw = Binwalk(file_path, signature=True, quiet=True, extract=True)
        bw.scan()
        
        for module in bw.modules:
            for result in module.results:
                output_str += f"Offset: {result.offset:#010x}    Description: {result.description}\n"
        
        if not output_str:
            output_str = "Không tìm thấy signature nào."
        
        extracted_dir = os.path.join(os.getcwd(), f"_{os.path.basename(file_path)}.extracted")
        if os.path.isdir(extracted_dir):
            output_str += f"\n--- Dữ liệu đã được giải nén vào: {extracted_dir} ---"
        
        logger.info(f"Phân tích Binwalk thành công cho file: {file_path}")
        return {'output': output_str}
    except Exception as e:
        logger.error(f"Lỗi Binwalk: {str(e)}\n{traceback.format_exc()}")
        return {'error': f'Lỗi khi chạy binwalk: {str(e)}'}

def run_yara_scan(file_path):
    """Quét file bằng YARA và trả về các luật khớp."""
    if not os.path.exists(YARA_RULE_FILE):
        logger.error(f"Không tìm thấy file luật YARA: {YARA_RULE_FILE}")
        return ['Lỗi: Không tìm thấy file luật YARA "detect_malware.yar"']
    if not os.path.exists(file_path):
        logger.error(f"File không tồn tại để quét: {file_path}")
        return ['Lỗi: File không tồn tại để quét.']
    
    try:
        rules = yara.compile(filepath=YARA_RULE_FILE)
        matches = rules.match(filepath=file_path)
        result = [match.rule for match in matches] if matches else ["Không phát hiện mẫu mã độc."]
        logger.info(f"Quét YARA thành công cho file: {file_path}")
        return result
    except Exception as e:
        logger.error(f"Lỗi YARA: {str(e)}\n{traceback.format_exc()}")
        return [f'Lỗi khi quét YARA: {str(e)}']

# --- Route của ứng dụng ---
@app.route('/', methods=['GET', 'POST'])
def upload_file_route():
    if request.method == 'POST':
        if 'file' not in request.files:
            logger.warning("Không có tệp nào được chọn")
            return render_template('index.html', error='Không có tệp nào được chọn')
        
        file = request.files['file']
        if file.filename == '':
            logger.warning("Tên tệp rỗng")
            return render_template('index.html', error='Không có tệp nào được chọn')
            
        if file and allowed_file(file.filename):
            temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.bin', dir=tempfile.gettempdir())
            file.save(temp_file.name)
            temp_file.close()
            temp_file_path = temp_file.name
            logger.info(f"File đã được lưu tạm tại: {temp_file_path}")

            # Chạy các phân tích
            binwalk_results = run_binwalk_analysis(temp_file_path)
            yara_matches = run_yara_scan(temp_file_path)
            
            # Dọn dẹp
            extracted_dir = os.path.join(os.getcwd(), f"_{os.path.basename(temp_file_path)}.extracted")
            try:
                if os.path.exists(temp_file_path):
                    os.unlink(temp_file_path)
                if os.path.isdir(extracted_dir):
                    shutil.rmtree(extracted_dir)
            except PermissionError as e:
                logger.warning(f"Không thể xóa file tạm do quyền: {e}")
            except Exception as e:
                logger.error(f"Lỗi khi dọn dẹp: {e}")
            
            return render_template('index.html',
                                  binwalk=binwalk_results,
                                  yara_matches=yara_matches,
                                  filename=file.filename,
                                  log_file=log_filename)

    return render_template('index.html')

@app.route('/download_log/<filename>')
def download_log(filename):
    """Xuất file log để tải về."""
    return send_file(filename, as_attachment=True)

if __name__ == '__main__':
    if not os.path.exists(YARA_RULE_FILE):
        logger.warning(f"Không tìm thấy file luật YARA '{YARA_RULE_FILE}'. Tạo file rỗng.")
        with open(YARA_RULE_FILE, 'w') as f:
            pass
    app.run(debug=True, host='127.0.0.1')