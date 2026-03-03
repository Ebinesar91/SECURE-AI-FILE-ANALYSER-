"""
utils.py - General Utility and Helper Functions

This module contains shared helper functions that can be used across multiple
domain modules. This includes logging setup, common file operations, or data validation.

Separation of Concerns:
- Prevents code duplication by hosting generic functionality.
- Does not contain domain-specific business logic.
"""

import logging
import os

def setup_logger(name="AuditorLogger"):
    """
    Configures and returns a standard logger for the application.
    
    Args:
        name (str): The name of the logger instance.
        
    Returns:
        logging.Logger: Configured logger.
    """
    # TODO: Set up logger format, stdout stream, and rotating file handler
    logger = logging.getLogger(name)
    return logger

def validate_file_exists(file_path):
    """
    Checks if a given file path exists and is a file.
    
    Args:
        file_path (str): The path to verify.
        
    Returns:
        bool: True if file exists and is accessible, False otherwise.
    """
    # TODO: Implement detailed path validation
    return os.path.isfile(file_path) if file_path else False
