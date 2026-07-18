import os

SECRET_KEY = os.environ.get("FLASK_SECRET", "dev-secret-change-me-please")
REDIS_URL = os.environ.get("REDIS_URL")
CREDENTIALS_FILE = os.path.join(os.path.dirname(__file__), "credentials.json")
CREDENTIALS_FILE_ENC = os.path.join(os.path.dirname(__file__), "credentials.enc")
PASSPHRASE_TTL = int(os.environ.get("PASSPHRASE_TTL", "600"))

# In-memory user store — replace with a DB or Vault in production
USERS = {"admin321": "admin123"}
