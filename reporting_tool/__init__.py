"""VAPT Reporting Tool Utility.

Generates Word-format VAPT reports for web, API, Android, iOS and thick-client
applications from either an Excel file (vulnerability name + severity) or a POC
zip (folder-per-vulnerability with screenshots). Vulnerability content is filled
from a self-seeding cache, falling back to the free MITRE CWE REST API.
"""

__version__ = "0.1.0"
