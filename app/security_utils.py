import re
import logging

class SecureLogger:

    def __init__(self, logger_name):

        self.logger = logging.getLogger(logger_name)

        self.sensitive_patterns = [

            (
                r'password["\s]*[:=]["\s]*([^"\s,}]+)',
                r'password="***MASKED***"'
            ),

            (
                r'api[_-]?key["\s]*[:=]["\s]*([^"\s,}]+)',
                r'api_key="***MASKED***"'
            )
        ]

    def _mask_sensitive_data(self, message):

        for pattern, replacement in self.sensitive_patterns:

            message = re.sub(
                pattern,
                replacement,
                message,
                flags=re.IGNORECASE
            )

        return message

    def info(self, message):

        masked_message = self._mask_sensitive_data(str(message))

        self.logger.info(masked_message)

def mask_secret(secret, visible_chars=4):

    if not secret or len(secret) <= visible_chars * 2:
        return "***MASKED***"

    return (
        secret[:visible_chars] +
        "*" * (len(secret) - visible_chars * 2) +
        secret[-visible_chars:]
    )