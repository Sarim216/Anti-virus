import os
import shutil
import subprocess
import logging
from pathlib import Path
from parseJson import ParseJson

# Configure basic logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

class Quarantine:
    def __init__(self, data: dict | None = None):
        """
        Initialize the Quarantine object.
        If configuration data is provided, load it using ParseJson.
        Ensure the quarantine directory exists.
        """
        self.store = None
        if data:
            self.store = ParseJson(
                data["configFilePath"], data["configFileName"], data["defaults"]
            )

        # Quarantine directory (user specific)
        self.quarantine_path_template = r"%UserProfile%\Documents\ByteAvenger_Quars"
        self.quarantine_dir = Path(os.path.expandvars(self.quarantine_path_template))

        try:
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            logging.error("Failed to create quarantine folder: %s", exc)
            # TODO: Create a universal fallback quarantine path (e.g., current working directory)

    def _kill_process(self, file_name: str) -> None:
        """
        Attempt to terminate a running process by its image name.
        Uses subprocess.run with a list of arguments to avoid shell injection.
        """
        try:
            # taskkill expects the image name without any path separators
            result = subprocess.run(
                ["taskkill", "/f", "/im", file_name],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                logging.warning(
                    "Unable to kill process %s: %s", file_name, result.stderr.strip()
                )
        except Exception as exc:
            logging.error("Exception while attempting to kill process %s: %s", file_name, exc)

    def kill_process(self, file_name: str) -> None:
        """
        Public wrapper for _kill_process to maintain backward compatibility.
        """
        self._kill_process(file_name)

    def quarantine(self, file_path: str, detection_space: str) -> None:
        """
        Quarantine a file by moving it to the quarantine directory.
        The process associated with the file (if any) is terminated first.
        """
        file_path_obj = Path(file_path)
        file_name = file_path_obj.name

        logging.info("Quarantining file: %s", file_name)

        # Attempt to kill the associated process (best‑effort)
        self._kill_process(file_name)

        # Record detection metadata before moving the file
        if self.store:
            self.store.setVal(str(file_path_obj), detection_space)

        destination = self.quarantine_dir / file_name
        try:
            shutil.move(str(file_path_obj), str(destination))
            logging.info("File moved to quarantine: %s", destination)
        except Exception as exc:
            logging.error("Failed to move file %s to quarantine: %s", file_path_obj, exc)

    def quarantine_files_in_archive(
        self, original_zip_path: str, preserve_archive_content: bool
    ) -> None:
        """
        Handle quarantine of files inside a zip archive.
        If preserve_archive_content is True, only the malicious file is removed
        and the archive is rebuilt; otherwise, the entire archive is quarantined.
        """
        original_zip_path_obj = Path(original_zip_path)
        logging.info("Processing archive: %s", original_zip_path_obj)

        file_name = original_zip_path_obj.name
        temp_zip_dir = Path("./scanExtracts")
        temp_zip_dir.mkdir(parents=True, exist_ok=True)

        if preserve_archive_content:
            # Re‑create the archive without the malicious file.
            # NOTE: The extraction step is assumed to have been performed elsewhere.
            archive_base, archive_ext = os.path.splitext(file_name)
            archive_ext = archive_ext.lstrip(".")
            shutil.make_archive(
                base_name=archive_base,
                format=archive_ext,
                root_dir=temp_zip_dir,
            )
            # Move the newly created archive back to the original location safely.
            rebuilt_archive = Path.cwd() / file_name
            try:
                shutil.move(str(rebuilt_archive), str(original_zip_path_obj))
                logging.info("Rebuilt archive moved to original location.")
            except Exception as exc:
                logging.error("Failed to replace original archive: %s", exc)
            finally:
                # Clean up temporary extraction directory.
                shutil.rmtree(temp_zip_dir, ignore_errors=True)
        else:
            # Quarantine the entire archive as a malicious entity.
            self.quarantine(str(original_zip_path_obj), "HARMFUL ZIP FILE")
            logging.info("Entire archive quarantined (preserve flag disabled).")

    def restore(self, original_path: str) -> None:
        """
        Restore a previously quarantined file to its original location.
        """
        original_path_obj = Path(original_path)
        file_name = original_path_obj.name
        quarantined_path = self.quarantine_dir / file_name

        if self.store:
            self.store.removeVal(original_path)

        if quarantined_path.is_file():
            try:
                shutil.move(str(quarantined_path), str(original_path_obj))
                logging.info("File restored from quarantine: %s", original_path_obj)
            except Exception as exc:
                logging.error("Failed to restore file %s: %s", original_path_obj, exc)
        else:
            logging.warning(
                "Quarantined file not found for %s; record removed.", original_path_obj
            )

    def remove(self, original_path: str) -> None:
        """
        Permanently delete a quarantined file and remove its record.
        """
        original_path_obj = Path(original_path)
        file_name = original_path_obj.name
        quarantined_path = self.quarantine_dir / file_name

        if self.store:
            self.store.removeVal(original_path)

        if quarantined_path.is_file():
            try:
                quarantined_path.unlink()
                logging.info("Quarantined file permanently removed: %s", quarantized_path)
            except Exception as exc:
                logging.error("Failed to delete quarantined file %s: %s", quarantined_path, exc)
        else:
            logging.warning(
                "Quarantined file not found for removal: %s; record removed.", original_path_obj
            )