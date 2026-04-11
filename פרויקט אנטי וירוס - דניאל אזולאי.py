import os
import requests
import time
import hashlib


API_KEY = input("Enter your VirusTotal API key: ")
HEADERS = {
    "x-apikey": API_KEY
}


# חישוב SHA256 של קובץ
def calculate_hash(file_path):
    with open(file_path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest()



# בדיקת קובץ ב-VirusTotal בעזרת ה-hash
def check_hash(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    response = requests.get(url, headers=HEADERS)

    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]

        print("Scan results:", stats)

        if stats["malicious"] > 0:
            print("Virus detected!")
        else:
            print("File is clean (found in database)")

        return True

    print("Hash not found in VirusTotal.")
    return False



# מעלה קובץ ל-VirusTotal
def upload_file(file_path):
    url = "https://www.virustotal.com/api/v3/files"

    with open(file_path, "rb") as file:
        files = {"file": file}
        response = requests.post(url, headers=HEADERS, files=files)

    if response.status_code != 200:
        print("Error uploading file:", response.text)
        return

    analysis_id = response.json()["data"]["id"]
    print("File uploaded. Analysis ID:", analysis_id)

    # תוצאה
    while True:
        result_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        result = requests.get(result_url, headers=HEADERS)

        if result.status_code != 200:
            print("Error getting results:", result.text)
            return

        result_data = result.json()
        status = result_data["data"]["attributes"]["status"]

        if status == "completed":
            stats = result_data["data"]["attributes"]["stats"]

            print("Final results:", stats)

            if stats["malicious"] > 0:
                print("Virus detected!")
            else:
                print("File is clean")

            break

        print("Waiting for scan...")
        time.sleep(5)


# סורק קובץ
def scan_file(file_path):
    print("Scanning:", file_path)

    file_hash = calculate_hash(file_path)
    print("SHA256:", file_hash)

    # First check by hash
    if not check_hash(file_hash):
        upload_file(file_path)



def scan_folder(folder_path):
    for item in os.listdir(folder_path):
        full_path = os.path.join(folder_path, item)

        if os.path.isfile(full_path):
            print("\n File:", item)
            scan_file(full_path)

        elif os.path.isdir(full_path):
            print("\n Folder:", item)
            scan_folder(full_path)


# ==============================
# Main
# ==============================
if __name__ == "__main__":
    path = input("Enter folder path: ")
    scan_folder(path)
