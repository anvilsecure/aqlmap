"""Base class for extraction methods."""

from abc import ABC, abstractmethod
from typing import Optional


class ExtractionMethod(ABC):
    """Base class for extraction methods."""
    
    @abstractmethod
    def wrap_payload(self, payload: str) -> str:
        """Wrap payload for this extraction method.
        
        Args:
            payload: Raw AQL payload (e.g., CURRENT_DATABASE())
            
        Returns:
            str: Wrapped payload (e.g., FAIL(CONCAT(...)))
        """
        pass
    
    @abstractmethod
    def extract_result(self, response: str) -> Optional[str]:
        """Extract the result from the response.
        
        Args:
            response: Raw response from the target, or elapsed seconds for time-based
            
        Returns:
            Optional[str]: Extracted result or None if not found
        """
        pass
