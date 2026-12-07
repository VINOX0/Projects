# Sample Emails

Place `.eml` files here for testing.

You can create a test sample by saving any suspicious email as `.eml` from your email client, or by crafting one manually with headers like:

```
From: support@secure-paypal.xyz
To: victim@example.com
Subject: URGENT: Verify your account now
Date: Mon, 01 Jan 2024 10:00:00 +0000
Return-Path: support@secure-paypal.xyz
Received: from mail.secure-paypal.xyz (spf=fail dkim=fail dmarc=fail)

Hello,

Your account has been suspended. Click here immediately to verify:
http://bit.ly/3XyZ9Ab

Attachment: invoice.exe
```