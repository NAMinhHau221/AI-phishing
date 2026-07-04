import logging
import os
from typing import Optional, Dict, Any

import requests

log = logging.getLogger(__name__)

GSB_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",          # phishing / deceptive sites
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]
PLATFORM_TYPES   = ["ANY_PLATFORM"]
ENTRY_TYPES      = ["URL"]

# Mapping threat type → human-readable Vietnamese label
THREAT_LABELS: Dict[str, str] = {
    "MALWARE":                      "Phần mềm độc hại (Malware)",
    "SOCIAL_ENGINEERING":           "Lừa đảo / Phishing",
    "UNWANTED_SOFTWARE":            "Phần mềm không mong muốn",
    "POTENTIALLY_HARMFUL_APPLICATION": "Ứng dụng có hại tiềm tàng",
}


class GoogleSafeBrowsing:
    def __init__(self):
        self.api_key: Optional[str] = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
        self.enabled: bool = bool(self.api_key)
        if not self.enabled:
            log.warning(
                "Google Safe Browsing disabled — set GOOGLE_SAFE_BROWSING_API_KEY in .env"
            )

    def lookup(self, url: str) -> Dict[str, Any]:
        """
        Gọi Google Safe Browsing API để kiểm tra URL.

        Returns:
            {
                "checked": bool,          # False nếu API key không có / lỗi
                "is_dangerous": bool,
                "threats": [              # list nếu có mối đe dọa
                    {
                        "threat_type": str,
                        "label": str,      # tiếng Việt
                        "platform": str,
                    }
                ],
                "google_warning": bool,   # True khi Google đang chặn trang này
                "warning_message": str,   # Thông báo người dùng thấy
                "error": str | None,
            }
        """
        if not self.enabled:
            return {
                "checked": False,
                "is_dangerous": False,
                "threats": [],
                "google_warning": False,
                "warning_message": "",
                "error": "Google Safe Browsing API key chưa được cấu hình",
            }

        payload = {
            "client": {
                "clientId":      "bachphu-phishing-detector",
                "clientVersion": "2.0.0",
            },
            "threatInfo": {
                "threatTypes":      THREAT_TYPES,
                "platformTypes":    PLATFORM_TYPES,
                "threatEntryTypes": ENTRY_TYPES,
                "threatEntries":    [{"url": url}],
            },
        }

        try:
            resp = requests.post(
                GSB_API_URL,
                params={"key": self.api_key},
                json=payload,
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json()

            matches = data.get("matches", [])
            threats = []
            for m in matches:
                tt = m.get("threatType", "UNKNOWN")
                threats.append({
                    "threat_type": tt,
                    "label":       THREAT_LABELS.get(tt, tt),
                    "platform":    m.get("platformType", "ANY_PLATFORM"),
                })

            is_dangerous = len(threats) > 0
            warning_msg  = ""
            if is_dangerous:
                labels = ", ".join(set(t["label"] for t in threats))
                warning_msg = (
                    f"⚠️ Google cảnh báo trang này nguy hiểm: {labels}. "
                    f"Khi truy cập Chrome/Google sẽ hiện màn hình cảnh báo đỏ."
                )

            return {
                "checked":        True,
                "is_dangerous":   is_dangerous,
                "threats":        threats,
                "google_warning": is_dangerous,
                "warning_message": warning_msg,
                "error":          None,
            }

        except requests.HTTPError as e:
            log.error(f"Google Safe Browsing HTTP error: {e}")
            return {
                "checked": False, "is_dangerous": False,
                "threats": [], "google_warning": False, "warning_message": "",
                "error": f"HTTP {e.response.status_code}: {e.response.text[:200]}",
            }
        except Exception as e:
            log.error(f"Google Safe Browsing error: {e}")
            return {
                "checked": False, "is_dangerous": False,
                "threats": [], "google_warning": False, "warning_message": "",
                "error": str(e),
            }


# Singleton
google_safebrowsing = GoogleSafeBrowsing()
