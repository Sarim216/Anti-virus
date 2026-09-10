import os
import json
import re
import pathlib
import logging
from typing import Any, Dict


class ParseJson:
    _FILENAME_PATTERN = re.compile(r'^[\w\-]+$')

    def __init__(self, configFilePath: str, configFileName: str, defaults: Dict[str, Any]):
        """
        Initialise the JSON parser with a safe path.
        """
        # Resolve and create the base directory safely
        self._base_path = pathlib.Path(configFilePath).resolve()
        self._base_path.mkdir(parents=True, exist_ok=True)

        # Validate and sanitise the file name to prevent path traversal
        safe_name = self._sanitize_filename(configFileName)
        self.PATH = (self._base_path / f"{safe_name}.json").resolve()

        # Ensure the final path is still within the intended base directory
        if not str(self.PATH).startswith(str(self._base_path)):
            raise ValueError("Invalid path traversal detected in config file name.")

        self.defaults = defaults
        self.data = self._load_data()

    @staticmethod
    def _sanitize_filename(name: str) -> str:
        """
        Allow only alphanumeric characters, underscores and hyphens in file names.
        """
        if not ParseJson._FILENAME_PATTERN.fullmatch(name):
            raise ValueError(f"Invalid config file name: {name}")
        return name

    def _load_data(self) -> Dict[str, Any]:
        """
        Load JSON data from the file, falling back to defaults on error.
        """
        try:
            with self.PATH.open('r', encoding='utf-8') as fp:
                return json.load(fp)
        except FileNotFoundError:
            self._write_defaults()
            return self.defaults.copy()
        except json.JSONDecodeError:
            # Corrupted JSON – reset to defaults
            self._write_defaults()
            return self.defaults.copy()
        except Exception as e:
            logging.error(f"Unexpected error loading config: {e}")
            self._write_defaults()
            return self.defaults.copy()

    def _write_defaults(self) -> None:
        """
        Write the default configuration to the file.
        """
        try:
            with self.PATH.open('w', encoding='utf-8') as fp:
                json.dump(self.defaults, fp, ensure_ascii=False, indent=2)
        except Exception as e:
            logging.error(f"Failed to write default config: {e}")

    def _write_data(self) -> None:
        """
        Persist the current in‑memory data to disk.
        """
        try:
            with self.PATH.open('w', encoding='utf-8') as fp:
                json.dump(self.data, fp, ensure_ascii=False, indent=2)
        except Exception as e:
            logging.error(f"Failed to write config data: {e}")

    def keyExists(self, key: str) -> bool:
        """
        Check if a key exists in the current configuration.
        """
        return key in self.data

    def getVal(self, key: str) -> Any:
        """
        Retrieve a value for a given key; returns None if the key is absent.
        """
        return self.data.get(key)

    def setVal(self, key: str, val: Any) -> None:
        """
        Set or update a configuration value and persist the change.
        """
        self.data[key] = val
        self._write_data()

    def removeVal(self, key: str) -> None:
        """
        Remove a key from the configuration if it exists and persist the change.
        """
        if key in self.data:
            del self.data[key]
            self._write_data()

    def purge(self) -> None:
        """
        Clear all configuration data and persist an empty JSON object.
        """
        self.data.clear()
        self._write_data()