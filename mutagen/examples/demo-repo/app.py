import os

DATABASE_URL = os.environ["DATABASE_URL"]  # read from env, never hard-coded


def handler(event):
    return {"status": "ok"}
