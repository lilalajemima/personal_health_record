import logging
import os

import requests

log = logging.getLogger(__name__)

SANDBOX_URL = "https://api.sandbox.africastalking.com/version1/messaging"
LIVE_URL = "https://api.africastalking.com/version1/messaging"


def send_sms(phone, message):
    api_key = os.getenv('AT_API_KEY')
    username = os.getenv('AT_USERNAME', 'sandbox')

    if not api_key:
        log.warning("AT_API_KEY not set, SMS to %s not sent: %s", phone, message)
        return False

    url = os.getenv('AT_SMS_URL') or (SANDBOX_URL if username == 'sandbox' else LIVE_URL)
    data = {"username": username, "to": phone, "message": message}
    if os.getenv('AT_SENDER_ID'):
        data["from"] = os.getenv('AT_SENDER_ID')

    try:
        response = requests.post(
            url,
            data=data,
            headers={"apiKey": api_key, "Accept": "application/json"},
            timeout=10
        )
        response.raise_for_status()
        return True
    except requests.RequestException:
        log.exception("Failed to send SMS to %s", phone)
        return False
