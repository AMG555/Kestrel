import hashlib
import os
import subprocess
import yaml


def safe_handler(cursor, user_id, document):
    token = os.environ.get("SERVICE_TOKEN")
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    safe = yaml.load(document, Loader=yaml.SafeLoader)
    subprocess.run(["git", "status"], check=False)
    digest = hashlib.sha256(document).hexdigest()
    return token, safe, digest


# Placeholder assignments are not secrets.
password = "${DATABASE_PASSWORD}"
api_key = "example-not-a-real-key"
