import logging
from typing import Optional


class Logger:
    """Simple logger wrapper for consistent logging across the application"""

    def __init__(self, name: str = "ssh_keygen", level: int = logging.WARNING):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)

        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)

    def debug(self, message: str, *args, **kwargs):
        self.logger.debug(message, *args, **kwargs)

    def info(self, message: str, *args, **kwargs):
        self.logger.info(message, *args, **kwargs)

    def warning(self, message: str, *args, **kwargs):
        self.logger.warning(message, *args, **kwargs)

    def error(self, message: str, *args, **kwargs):
        self.logger.error(message, *args, **kwargs)

    def critical(self, message: str, *args, **kwargs):
        self.logger.critical(message, *args, **kwargs)

    def set_level(self, level: int):
        self.logger.setLevel(level)


def get_logger(name: Optional[str] = None, verbose: bool = False) -> Logger:
    """Get logger instance with appropriate level based on verbosity"""
    level = logging.INFO if verbose else logging.WARNING
    return Logger(name or "ssh_keygen", level)