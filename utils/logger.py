#!/usr/bin/env python3
"""
Logging utilities for the NIDS project
"""
import logging
import os
from colorama import init, Fore, Style

# Initialize colorama for colored terminal output
init()

def setup_logger(name, log_file=None, level=logging.INFO):
    """
    Set up and configure a logger instance
    
    Args:
        name (str): Name of the logger
        log_file (str): Path to log file (optional)
        level (int): Logging level
        
    Returns:
        logging.Logger: Configured logger instance
    """
    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Remove existing handlers if any
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
    
    # Create console handler with formatting
    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    
    # Define format for the logs
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(formatter)
    
    # Add console handler to logger
    logger.addHandler(console_handler)
    
    # If log file is specified, add file handler
    if log_file:
        # Create directory if it doesn't exist
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Create file handler
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        
        # Add file handler to logger
        logger.addHandler(file_handler)
    
    return logger

class ColoredLogger:
    """
    A wrapper class for logger that adds color to console output
    """
    def __init__(self, logger):
        """
        Initialize with a logger
        
        Args:
            logger (logging.Logger): The logger to wrap
        """
        self.logger = logger
    
    def debug(self, message):
        """Log debug message in blue"""
        self.logger.debug(f"{Fore.BLUE}{message}{Style.RESET_ALL}")
    
    def info(self, message):
        """Log info message in green"""
        self.logger.info(f"{Fore.GREEN}{message}{Style.RESET_ALL}")
    
    def warning(self, message):
        """Log warning message in yellow"""
        self.logger.warning(f"{Fore.YELLOW}{message}{Style.RESET_ALL}")
    
    def error(self, message):
        """Log error message in red"""
        self.logger.error(f"{Fore.RED}{message}{Style.RESET_ALL}")
    
    def critical(self, message):
        """Log critical message in red and bold"""
        self.logger.critical(f"{Fore.RED}{Style.BRIGHT}{message}{Style.RESET_ALL}")
