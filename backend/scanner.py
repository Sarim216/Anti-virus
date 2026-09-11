import hashlib
import os
import yara
from quarantineThreats import Quarantine
import subprocess
import time
import datetime


class Scanner:
    fileTypes = [
        ".nobu",
        ".vbs",
        ".ps",
        ".ps1",
        ".rar",
        ".tmp",
        ".bas",
        ".bat",
        ".chm",
        ".cmd",
        ".com",
        ".cpl",
        ".crt",
        ".dll",
        ".exe",
        ".hta",
        ".js",
        ".lnk",
        ".msc",
        ".ocx",
        ".pcd",
        ".pif",
        ".pot",
        ".pdf",
        ".reg",
        ".scr",
        ".sct",
        ".sys",
        ".url",
        ".vb",
        ".vbe",
        ".wsc",
        ".wsf",
        ".wsh",
        ".ct",
        ".t",
        ".input",
        ".war",
        ".jsp",
        ".jspx",
        ".php",
        ".asp",
        ".aspx",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".log",
        ".dump",
        ".pwd",
        ".w",
        ".txt",
        ".conf",
        ".cfg",
        ".config",
        ".psd1",
        ".psm1",
        ".ps1xml",
        ".clixml",
        ".psc1",
        ".pssc",
        ".pl",
        ".www",
        ".rdp",
        ".jar",
        ".docm",
        ".zip",
        ".tar",
        ".msi",
    ]

    def __init__(self, signatures, rootPath):
        import sys

        self.__signatures = signatures
        if getattr(sys, "frozen", False):
            # Current Path
            self.__rootPath = "."
        else:
            self.__rootPath = rootPath

        self.quarantineData = {
            "configFileName": "quar_info",
            "configFilePath": os.path.join(self.__rootPath, "config"),
            "defaults": {},
        }

        try:
            compiled_rules_path = os.path.join(self.__rootPath, "compiledRules")
            while not os.path.exists(compiled_rules_path):
                print("Waiting for resources to compile...")
                time.sleep(1)
            # Initialize yara rules
            self.peid_rules = yara.load(compiled_rules_path)
        except Exception as e:
            print("printing Exceptions", e)

        print("-----Scanner Initialized-----")
        self.quar = Quarantine(self.quarantineData)

    def getFileHash(self, path):
        try:
            with open(path, "rb") as f:
                file_bytes = f.read()
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            return file_hash if file_hash else ""
        except (PermissionError, OSError):
            print("Permission Error")
            return "ByteAvenger_PERMISSION_ERROR"

    def verifyExecutableSignature(self, path):
        # Ensure we work with an absolute, safely escaped path
        safe_path = os.path.abspath(path).replace('"', r'\"')
        ps_script = f'(Get-AuthenticodeSignature -FilePath "{safe_path}").Status'
        process = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
        )
        now = time.time()
        age_in_sec = now - os.stat(path).st_mtime
        age = str(datetime.timedelta(seconds=age_in_sec))

        status = process.stdout.strip()
        if status in ("HashMismatch", "UnknownError"):
            return {"score": 80, "age": age}
        if status == "NotTrusted":
            return {"score": 70, "age": age}
        if status == "NotSigned":
            return {"score": 30, "age": age}
        return {"score": 0, "age": age}

    def handleArchives(self, path):
        print("Handling Archive!!")
        import shutil

        try:
            archive_extract_path = "./scanExtracts"
            if os.path.abspath(archive_extract_path) in os.path.abspath(path):
                print("Skipped to avoid recursion. Depth=1 for scanning archives!")
                return "DONE!"

            if not os.path.exists(archive_extract_path):
                os.mkdir(archive_extract_path)

            shutil.unpack_archive(path, archive_extract_path)
            verdicts = self.scanFolders(archive_extract_path)

            if any(v.startswith("[S]") or v.startswith("[Y]") for v in verdicts.values()):
                if os.path.exists(archive_extract_path):
                    print("Malware detected in archive")
                    from notifypy import Notify

                    notification = Notify()
                    notification.title = "Archive Repaired"
                    notification.message = (
                        "Archive with malicious content repaired. Malware removed, Safe content preserved!"
                    )
                    notification.send()
                    self.quar.quarantineFilesInArchive(
                        originalZipPath=path, preserveArchiveContent=True
                    )
        except Exception as e:
            print(e)

        return "DONE!"

    def scanFile(self, path):
        detection_space = "SAFE"
        susp_score = 0
        is_archive = False
        file_extension = ".unknown"

        try:
            file_extension = os.path.splitext(path)[1].lower()

            if file_extension == ".unknown" or file_extension not in self.fileTypes:
                return "SKIPPED"

            hash_to_chk = self.getFileHash(path)

            if hash_to_chk == "ByteAvenger_PERMISSION_ERROR":
                return "SKIPPED"

            if file_extension in (".zip", ".tar"):
                is_archive = True

            if not is_archive and file_extension in (".exe", ".msi"):
                print("Analyzing file signature....")
                exe_sig_data = self.verifyExecutableSignature(path)
                susp_score += exe_sig_data["score"]
                if susp_score >= 70:
                    detection_space = "Invalid Signature"

            if hash_to_chk and susp_score < 70:
                if hash_to_chk in self.__signatures:
                    susp_score += 100
                    detection_space = f"[S]{self.__signatures[hash_to_chk]}"

                if not is_archive and susp_score == 0:
                    try:
                        matches = self.peid_rules.match(path)
                        if matches:
                            for match in matches:
                                if "score" in match.meta:
                                    susp_score += int(match.meta["score"])
                                else:
                                    susp_score += 20
                                detection_space = f"[Y]{match}"
                        else:
                            return "SAFE"
                    except Exception:
                        print("SKIPPED!")
                        pass

            if not is_archive and susp_score >= 70:
                notif_str = f"ByteAvenger is taking action against detected malware {path}"
                from notifypy import Notify

                notification = Notify()
                notification.title = "Malware Detected"
                notification.message = notif_str
                notification.send()
                self.quar.quarantine(path, detection_space)

            if is_archive:
                self.handleArchives(path)

            return detection_space
        except Exception:
            return "SKIPPED"

    def scanFolders(self, location):
        directories = []
        if isinstance(location, list):
            for target in location:
                for dirpath, _, filenames in os.walk(target):
                    directories.extend(
                        [os.path.join(dirpath, file) for file in filenames]
                    )
        elif isinstance(location, str):
            for dirpath, _, filenames in os.walk(location):
                directories.extend(
                    [os.path.join(dirpath, file) for file in filenames]
                )

        scan_report = {}
        for file_path in directories:
            verdict = self.scanFile(file_path)
            if verdict:
                scan_report[file_path] = verdict
        return scan_report