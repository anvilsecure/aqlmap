"""Encoding/decoding utilities for different payload and response formats."""

import html
import json
import urllib.parse


class Encoder:
    """Encode payloads for different target formats.
    
    INPUT ENCODING: Applied before sending the payload to the server.
    Determines how the AQL payload string itself is formatted in the HTTP request.
    """
    
    @staticmethod
    def plaintext(payload: str) -> str:
        """Keep payload as plaintext (no encoding).
        
        Args:
            payload: The payload string
            
        Returns:
            str: The payload unchanged
        """
        return payload
    
    @staticmethod
    def urlencoded(payload: str) -> str:
        """URL-encode the payload.
        
        Used for query strings and URL-encoded form bodies.
        
        Args:
            payload: The payload string
            
        Returns:
            str: URL-encoded payload
        """
        return urllib.parse.quote(payload, safe="")
    
    @staticmethod
    def json(payload: str) -> str:
        """JSON-encode the payload (escape as JSON string).
        
        Converts the payload to a JSON string value with proper escaping.
        
        Args:
            payload: The payload string
            
        Returns:
            str: JSON-encoded payload (with quotes and escaping)
        """
        return json.dumps(payload)
    
    @staticmethod
    def encode(payload: str, encoding: str) -> str:
        """Encode payload in specified format.
        
        Args:
            payload: The payload string to encode
            encoding: Encoding format (plaintext, urlencoded, json)
            
        Returns:
            str: Encoded payload
            
        Raises:
            ValueError: If encoding not supported
        """
        methods = {
            "plaintext": Encoder.plaintext,
            "urlencoded": Encoder.urlencoded,
            "json": Encoder.json,
        }
        
        if encoding not in methods:
            raise ValueError(f"Unknown input encoding: {encoding}. Supported: {list(methods.keys())}")
        
        return methods[encoding](payload)


class Decoder:
    """Decode responses in different formats.
    
    OUTPUT ENCODING: Applied after receiving the response from the server.
    Determines how the extracted data is decoded from the HTTP response.
    """
    
    @staticmethod
    def plaintext(data: str) -> str:
        """Keep response as plaintext (no decoding).
        
        Args:
            data: Response string
            
        Returns:
            str: The response unchanged
        """
        return data
    
    @staticmethod
    def json(data: str) -> str:
        """Decode JSON response.
        
        Parses JSON and returns the string value if it's a JSON string,
        or formats it back to JSON if it's an object/array.
        
        Args:
            data: JSON response string
            
        Returns:
            str: Decoded/formatted data
        """
        try:
            parsed = json.loads(f'"{data}"')
            if isinstance(parsed, str):
                # If it's a JSON string, return the unescaped string value
                return parsed
            # If it's an object/array, return formatted JSON
            return json.dumps(parsed, indent=2)
        except (ValueError):
            # If not valid JSON, return as-is
            return data
    
    @staticmethod
    def html(data: str) -> str:
        """Decode HTML-encoded response.
        
        Unescapes HTML entities (e.g., &lt; becomes <, &quot; becomes ")
        
        Args:
            data: HTML-encoded response string
            
        Returns:
            str: Unescaped HTML data
        """
        return html.unescape(data)
    
    @staticmethod
    def decode(data: str, encoding: str) -> str:
        """Decode response in specified format.
        
        Args:
            data: Response data
            encoding: Encoding format (plaintext, json, html)
            
        Returns:
            str: Decoded data
            
        Raises:
            ValueError: If encoding not supported
        """
        methods = {
            "plaintext": Decoder.plaintext,
            "json": Decoder.json,
            "html": Decoder.html,
        }
        
        if encoding not in methods:
            raise ValueError(f"Unknown output encoding: {encoding}. Supported: {list(methods.keys())}")
        
        return methods[encoding](data)
