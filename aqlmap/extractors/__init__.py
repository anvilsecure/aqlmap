"""Extraction methods for AQL injection: error-based, reflected, blind, time-based."""

from typing import Optional

from .base import ExtractionMethod
from .blind import BlindBasedExtraction
from .error_based import ErrorBasedExtraction
from .reflected import ReflectedExtraction
from .time_based import TimeBasedExtraction


def get_extraction_method(
    method_name: str,
    string_true: Optional[str] = None,
    string_false: Optional[str] = None,
    injection_engine=None,
    delay: float = 1.0,
) -> ExtractionMethod:
    """Get extraction method by name.
    
    Args:
        method_name: Name of extraction method (error, reflected, blind, timebased)
        string_true: String to match for True result (blind only)
        string_false: String to match for False result (blind only)
        injection_engine: Reference to InjectionEngine for blind extraction
        delay: Delay in seconds for time-based extraction (default: 1.0)
        
    Returns:
        ExtractionMethod: Extraction method instance
        
    Raises:
        ValueError: If method not supported
    """
    if method_name == "error":
        return ErrorBasedExtraction()
    elif method_name == "reflected":
        return ReflectedExtraction()
    elif method_name == "blind":
        return BlindBasedExtraction(
            string_true=string_true,
            string_false=string_false,
            injection_engine=injection_engine
        )
    elif method_name == "time":
        return TimeBasedExtraction(
            delay=delay,
            injection_engine=injection_engine
        )
    else:
        raise ValueError(f"Unknown extraction method: {method_name}. Supported: error, reflected, blind, time")


__all__ = [
    "ExtractionMethod",
    "ErrorBasedExtraction",
    "ReflectedExtraction",
    "BlindBasedExtraction",
    "TimeBasedExtraction",
    "get_extraction_method",
]
