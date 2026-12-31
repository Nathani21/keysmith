"""Calls to other companies."""

import smtplib
import ssl

import httpx
import requests

CA_BUNDLE = "/etc/ssl/partner-ca.pem"
session = requests.Session()
session.verify = False  # BAD KS008


def stock(sku):
    return requests.get(f"https://stock.partner.invalid/{sku}", timeout=10, verify=False).json()  # BAD KS008


def prices():
    with httpx.Client(verify=False) as client:  # BAD KS008
        return client.get("https://prices.partner.invalid").json()


def open_socket_context():
    context = ssl.create_default_context()
    context.check_hostname = False  # BAD KS008
    context.verify_mode = ssl.CERT_NONE
    return context


def old_context():
    return ssl._create_unverified_context()  # BAD KS008


def send_mail(message, password):
    with smtplib.SMTP("mail.partner.invalid", 587) as server:
        server.starttls()  # BAD KS008
        server.login("shop", password)
        server.send_message(message)


def fetch(url, check=False):
    return requests.get(url, verify=check, timeout=10)  # BAD KS008


def orders():
    return requests.get("https://orders.partner.invalid", timeout=10).json()


def returns():
    return requests.get("https://returns.partner.invalid", verify=CA_BUNDLE, timeout=10).json()


def send_mail_well(message, password):
    with smtplib.SMTP("mail.partner.invalid", 587) as server:
        server.starttls(context=ssl.create_default_context())
        server.login("shop", password)
        server.send_message(message)


def verify_address(address, verify=False):
    return bool(address) or verify
