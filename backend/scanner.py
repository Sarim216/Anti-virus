import hashlib
import os
import yara
import subprocess
import time
import datetime
from quarantineThreats import Quarantine
from notifypy import Notify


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
            return hashlib.sha256(file_bytes).hexdigest()
        except (PermissionError, OSError):
            print("Permission Error")
            return "ByteAvenger_PERMISSION_ERROR"

    def verifyExecutableSignature(self, path):
        # Safely escape single quotes for PowerShell
        safe_path = path.replace("'", "''")
        command = f"(Get-AuthenticodeSignature -FilePath '{safe_path}').Status"
        process = subprocess.run(
            ["Powershell", "-NoProfile", "-Command", command],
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
        archive_extract_path = os.path.abspath("./scanExtracts")
        try:
            if os.path.commonpath([archive_extract_path, os.path.abspath(path)]) == archive_extract_path:
                print("Skipped to avoid recursion. Depth=1 for scanning archives!")
                return "DONE!"

            if not os.path.exists(archive_extract_path):
                os.makedirs(archive_extract_path, exist_ok=True)

            shutil.unpack_archive(path, archive_extract_path)
            verdicts = self.scanFolders(archive_extract_path)

            # Check if any detection markers are present
            if any(v.startswith("[S]") or v.startswith("[Y]") for v in verdicts.values()):
                print("Malware detected in archive")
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
        detectionSpace = "SAFE"
        suspScore = 0
        isArchive = False

        try:
            fileExtension = os.path.splitext(path)[1].lower()

            if fileExtension not in self.fileTypes:
                return "SKIPPED"

            hash_to_chk = self.getFileHash(path)
            if hash_to_chk == "ByteAvenger_PERMISSION_ERROR":
                return "SKIPPED"

            if fileExtension in (".zip", ".tar"):
                isArchive = True

            if not isArchive and fileExtension in (".exe", ".msi"):
                print("Analyzing file signature....")
                exe_sig_data = self.verifyExecutableSignature(path)
                suspScore += exe_sig_data["score"]
                if suspScore >= 70:
                    detectionSpace = "Invalid Signature"

            if hash_to_chk and suspScore < 70:
                # Signature based detection
                if hash_to_chk in self.__signatures:
                    suspScore += 100
                    detectionSpace = "[S]" + self.__signatures[hash_to_chk]

                # YARA rules detection
                if not isArchive and suspScore == 0:
                    try:
                        matches = self.peid_rules.match(path)
                        if matches:
                            for match in matches:
                                if "score" in match.meta:
                                    suspScore += int(match.meta["score"])
                                else:
                                    suspScore += 20  # Default score when not provided
                                detectionSpace = "[Y]" + str(match)
                        else:
                            return "SAFE"
                    except Exception:
                        # YARA loading or matching errors should not halt scanning
                        pass

            if not isArchive and suspScore >= 70:
                notif_str = f"ByteAvenger is taking action against detected malware {path}"
                notification = Notify()
                notification.title = "Malware Detected"
                notification.message = notif_str
                notification.send()
                self.quar.quarantine(path, detectionSpace)

            if isArchive:
                self.handleArchives(path)

            return detectionSpace
        except Exception:
            return "SKIPPED"

    def scanFolders(self, location):
        directories = []

        if isinstance(location, list):
            targets = location
        else:
            targets = [location]

        for target in targets:
            for dirpath, _, filenames in os.walk(target):
                for file in filenames:
                    directories.append(os.path.join(dirpath, file))

        scanReport = {}
        for file_path in directories:
            verdict = self.scanFile(file_path)
            if verdict:
                scanReport[file_path] = verdict
        return scanReport