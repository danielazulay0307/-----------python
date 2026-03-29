import os

def fileCheck (path):
    # עוברים על כל מה שיש בתוך התיקייה
    for item in os.listdir(path):
        full_path = os.path.join(path, item)

        # אם זה קובץ
        if os.path.isfile(full_path):
            print("קובץ:", item)

        # אם זו תיקייה
        elif os.path.isdir(full_path):
            print("תיקייה:", item)
            
            fileCheck(full_path)

#לביצוע הפעולה
#path =input()
#print(fileCheck(path))