import os
import time
import hashlib
import requests

API_KEY = "3313a496d1a1f23110643acaf174cc2f85223874fc9c069f45a9f537e30d084d"

# יוצרים חיבור קבוע כדי לייעל את הבקשות לשרת
SESSION = requests.Session()
SESSION.headers.update({"x-apikey": API_KEY})


def calculate_hash(file_path, chunk_size=65536):
    # מחשב חתימת SHA256 לקובץ בצורה בטוחה שלא תעמיס על הזיכרון.
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def check_hash(file_hash):
    # בודק האם החתימה של הקובץ כבר קיימת במסד הנתונים של VirusTotal.
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    try:
        response = SESSION.get(url)
        if response.status_code == 200:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            print(f"Scan results: {stats}")
            if stats.get("malicious", 0) > 0:
                print("Warning: Virus detected!")
            else:
                print("File is clean (found in database).")
            return True
        elif response.status_code == 404:
            return False
        else:
            print(f"API Error: {response.status_code} - {response.text}")
            return False
    except requests.RequestException as e:
        print(f"Network error: {e}")
        return False


def upload_file(file_path):
    # מעלה קובץ חדש לשרת וממתין עד שהסריקה תסתיים.
    url = "https://www.virustotal.com/api/v3/files"
    try:
        with open(file_path, "rb") as file:
            response = SESSION.post(url, files={"file": file})
        
        if response.status_code != 200:
            print(f"Error uploading file: {response.text}")
            return

        analysis_id = response.json()["data"]["id"]
        print(f"File uploaded. Analysis ID: {analysis_id}")

        # לולאה שממתינה לתוצאות הסריקה
        while True:
            result_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            result = SESSION.get(result_url)
            
            if result.status_code != 200:
                print(f"Error getting results: {result.text}")
                return

            result_data = result.json()
            status = result_data["data"]["attributes"]["status"]

            if status == "completed":
                stats = result_data["data"]["attributes"]["stats"]
                print(f"Final results: {stats}")
                if stats.get("malicious", 0) > 0:
                    print("Warning: Virus detected!")
                else:
                    print("File is clean.")
                break

            print("Waiting for scan to complete...")
            try:
                time.sleep(10)
            except KeyboardInterrupt:
                print("Scan interrupted by user.")
                return

    except requests.RequestException as e:
        print(f"Network error during upload: {e}")


def scan_file(file_path):
    print(f"\nScanning file: {file_path}")
    file_hash = calculate_hash(file_path)
    print(f"SHA256: {file_hash}")
    
    if not check_hash(file_hash):
        upload_file(file_path)
    
    # השהיה למניעת חריגה ממגבלת הבקשות של ה-API החינמי
    time.sleep(15)


def scan_folder(folder_path):
    # עובר על כל התיקיות והקבצים בצורה אוטומטית.
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            full_path = os.path.join(root, file)
            scan_file(full_path)


if __name__ == "__main__":
    path = input("Enter file or folder path: ").strip('"\'')
    
    if os.path.isfile(path):
        # אם המשתמש הכניס נתיב של קובץ יחיד
        scan_file(path)
    elif os.path.isdir(path):
        # אם המשתמש הכניס נתיב של תיקייה
        scan_folder(path)
    else:
        print("Invalid path. Please enter a valid file or folder path.")
