import os
import logging
import pathlib
import win32file
import win32con
from parseJson import ParseJson

# Configure a basic logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

def _is_excluded_path(target_path: pathlib.Path, excluded_paths: list[pathlib.Path]) -> bool:
    """
    Determine if ``target_path`` resides within any of the ``excluded_paths``.
    """
    try:
        target_resolved = target_path.resolve(strict=False)
        for excl in excluded_paths:
            try:
                if target_resolved.is_relative_to(excl.resolve(strict=False)):
                    return True
            except AttributeError:
                # Python < 3.9 fallback
                if str(target_resolved).lower().startswith(str(excl).lower() + os.sep):
                    return True
        return False
    except Exception as exc:
        logger.debug("Path exclusion check failed: %s", exc)
        return False


def systemWatcher(ByteAvengerScanner, SYSTEM_DRIVE, thread_resume):
    """
    Monitors the root of the system drive for file system changes,
    scanning newly observed files unless they belong to an excluded
    location.
    """
    ByteAvenger_SCAN_CACHE = ParseJson("./config", "ByteAvenger_scancache.json", {})
    ByteAvenger_CACHE_MAXSIZE = 500_000  # 500 KB

    # Build a list of paths that should be ignored by the scanner
    excluded_paths = [
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "Prefetch",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "Temp",
        pathlib.Path(SYSTEM_DRIVE) / "$Recycle.Bin",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "ServiceState",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "Logs",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "ServiceProfiles",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "System32",
        pathlib.Path(SYSTEM_DRIVE) / "Windows" / "bootstat.dat",
    ]

    while thread_resume.wait():
        # Watch the root of the system drive (e.g., C:\)
        path_to_watch = pathlib.Path(SYSTEM_DRIVE)

        # Create a handle that can monitor directory changes
        hDir = win32file.CreateFile(
            str(path_to_watch),
            win32con.GENERIC_READ,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
            None,
            win32con.OPEN_EXISTING,
            win32con.FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )

        results = win32file.ReadDirectoryChangesW(
            hDir,
            1024,
            True,
            win32con.FILE_NOTIFY_CHANGE_FILE_NAME
            | win32con.FILE_NOTIFY_CHANGE_DIR_NAME
            | win32con.FILE_NOTIFY_CHANGE_ATTRIBUTES
            | win32con.FILE_NOTIFY_CHANGE_SIZE
            | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE
            | win32con.FILE_NOTIFY_CHANGE_SECURITY,
            None,
            None,
        )

        for action, file_name in results:
            # Build the full path of the changed item safely
            path_to_scan = path_to_watch / file_name
            logger.debug("Detected change: %s %s", action, file_name)

            # Skip processing if the path is already cached
            if ByteAvenger_SCAN_CACHE.keyExists(str(path_to_scan)):
                continue

            # Determine if the path should be excluded
            if _is_excluded_path(path_to_scan, excluded_paths):
                continue

            # Also exclude the quarantine directory if configured
            quarantine_dir = getattr(ByteAvengerScanner.quar, "QuarantineDir", None)
            if quarantine_dir and _is_excluded_path(
                path_to_scan, [pathlib.Path(quarantine_dir)]
            ):
                continue

            try:
                if path_to_scan.exists():
                    verdict = ByteAvengerScanner.scanFile(str(path_to_scan))
                    ByteAvenger_SCAN_CACHE.setVal(str(path_to_scan), verdict)
            except Exception as exc:
                logger.error("Error scanning %s: %s", path_to_scan, exc)

        # Purge the cache if it exceeds the configured size limit
        try:
            if os.path.getsize(ByteAvenger_SCAN_CACHE.PATH) >= ByteAvenger_CACHE_MAXSIZE:
                ByteAvenger_SCAN_CACHE.purge()
                logger.info("Cache size exceeded limit; purging.")
        except OSError as exc:
            logger.debug("Cache size check failed: %s", exc)

    logger.info("RTP waiting to start...")