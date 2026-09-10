import os
import shutil
import subprocess
from pathlib import Path
from parseJson import ParseJson


class Quarantine:
    def __init__(self, data: dict | None = None):
        if data:
            self.store = ParseJson(
                data["configFilePath"], data["configFileName"], data["defaults"]
            )
        # QuarantinePath = "C:\\ProgramData\\ByteAvenger_Quars"
        self.quarantine_path = R"%UserProfile%\\Documents\\ByteAvenger_Quars"
        self.quarantine_dir = Path(os.path.expandvars(self.quarantine_path))

        if not self.quarantine_dir.exists():
            try:
                self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            except Exception as exc:
                print(f"Cannot create quarantine folder: {exc}")

    def _is_executable(self, file_path: Path) -> bool:
        """Return True if the file appears to be an executable."""
        return file_path.is_file() and os.access(file_path, os.X_OK)

    def kill_process(self, file_name: str) -> None:
        """
        Attempt to terminate a process by its image name.
        Uses subprocess.run with a list to avoid shell injection.
        """
        if not file_name:
            return
        try:
            # Ensure the file name does not contain path separators
            safe_name = Path(file_name).name
            subprocess.run(
                ["taskkill", "/F", "/IM", safe_name],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as exc:
            print(f"Cannot kill process {file_name}: {exc}")

    def quarantine(self, file_path: str, detection_space: str) -> None:
        """
        Move a malicious file to the quarantine directory after optionally killing its process.
        """
        src_path = Path(file_path).resolve()
        file_name = src_path.name

        print(f"Name of file: {file_name}")
        print(f"Path of file: {src_path}")

        try:
            # Kill the process only if the file is executable
            if self._is_executable(src_path):
                self.kill_process(file_name)
        finally:
            # Record the detection
            self.store.setVal(str(src_path), detection_space)

            # Ensure the destination stays inside the quarantine directory
            dest_path = self.quarantine_dir / file_name
            try:
                shutil.move(str(src_path), str(dest_path))
                print("DONE IN QUARS!!!")
            except Exception as exc:
                print(f"Failed to quarantine {src_path}: {exc}")

    def quarantine_files_in_archive(self, original_zip_path: str, preserve_archive_content: bool) -> None:
        """
        Handle quarantine of files inside a zip archive.
        If preserve_archive_content is True, only the malicious file is removed and the archive is rebuilt.
        Otherwise, the entire archive is moved to quarantine.
        """
        original_path = Path(original_zip_path).resolve()
        print(f"Original Zip Path: {original_path}")

        file_name = original_path.name
        temp_extract_dir = Path("./scanExtracts").resolve()

        if not temp_extract_dir.exists():
            temp_extract_dir.mkdir(parents=True, exist_ok=True)

        if preserve_archive_content:
            # Rebuild the archive without the malicious file.
            # Assuming the malicious file has already been removed from temp_extract_dir.
            base_name = temp_extract_dir / file_name.rsplit(".", 1)[0]
            archive_format = file_name.rsplit(".", 1)[-1]

            try:
                shutil.make_archive(str(base_name), archive_format, root_dir=str(temp_extract_dir))
                rebuilt_archive = Path(f"{base_name}.{archive_format}")

                # Replace the original archive with the rebuilt one
                shutil.move(str(rebuilt_archive), str(original_path))
                print("Preserved!")
            except Exception as exc:
                print(f"Failed to preserve archive {original_path}: {exc}")
            finally:
                shutil.rmtree(temp_extract_dir, ignore_errors=True)
        else:
            # Quarantine the entire zip file
            self.quarantine(str(original_path), "HARMFUL ZIP FILE")
            print("Not Preserved!")

    def restore(self, original_path: str) -> None:
        """
        Restore a file from quarantine back to its original location.
        """
        original = Path(original_path).resolve()
        file_name = original.name
        quarantine_file = self.quarantine_dir / file_name

        self.store.removeVal(str(original))

        if quarantine_file.exists():
            try:
                shutil.move(str(quarantine_file), str(original))
                print(f"Restored {file_name}")
            except Exception as exc:
                print(f"Failed to restore {file_name}: {exc}")
        else:
            print("File Not Found, removing quarantine record!")

    def remove(self, original_path: str) -> None:
        """
        Permanently delete a quarantined file and remove its record.
        """
        original = Path(original_path).resolve()
        file_name = original.name
        quarantine_file = self.quarantine_dir / file_name

        self.store.removeVal(str(original))

        if quarantine_file.exists():
            try:
                quarantine_file.unlink()
                print(f"Removed {file_name}")
            except Exception as exc:
                print(f"Failed to remove {file_name}: {exc}")
        else:
            print("File Not Found, removing quarantine record!")