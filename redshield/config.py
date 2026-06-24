"""
RedShield Compliance OS — Application Configuration
All environment variables read in one place. Never scattered across files.
"""

import os

# Base directory = the folder containing this config.py file
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Default data directory: ./data/ (works locally without any env var)
# In Docker / production set DB_PATH and REPORTS_DIR via environment variables.
_DEFAULT_DB      = os.path.join(_BASE_DIR, 'data', 'redshield.db')
_DEFAULT_REPORTS = os.path.join(_BASE_DIR, 'data', 'reports')


class Config:
    # ── Core ─────────────────────────────────────────────────────────────────
    SECRET_KEY    = os.getenv('SECRET_KEY', 'dev-only-insecure-change-me')
    DB_PATH       = os.getenv('DB_PATH',      _DEFAULT_DB)
    REPORTS_DIR   = os.getenv('REPORTS_DIR',  _DEFAULT_REPORTS)

    # ── Redis / Celery ────────────────────────────────────────────────────────
    REDIS_URL     = os.getenv('REDIS_URL', 'redis://redis:6379/0')

    # ── Stripe ────────────────────────────────────────────────────────────────
    STRIPE_SECRET_KEY      = os.getenv('STRIPE_SECRET_KEY', '')
    STRIPE_PUBLISHABLE_KEY = os.getenv('STRIPE_PUBLISHABLE_KEY', '')
    STRIPE_WEBHOOK_SECRET  = os.getenv('STRIPE_WEBHOOK_SECRET', '')
    STRIPE_PRICE_STARTER   = os.getenv('STRIPE_PRICE_STARTER', '')
    STRIPE_PRICE_BUSINESS  = os.getenv('STRIPE_PRICE_BUSINESS', '')
    STRIPE_PRICE_COMPLIANCE= os.getenv('STRIPE_PRICE_COMPLIANCE', '')
    STRIPE_SUCCESS_URL     = os.getenv('STRIPE_SUCCESS_URL', 'http://localhost:8000/billing/success')
    STRIPE_CANCEL_URL      = os.getenv('STRIPE_CANCEL_URL', 'http://localhost:8000/billing')

    # ── CORS ──────────────────────────────────────────────────────────────────
    ALLOWED_ORIGIN = os.getenv('ALLOWED_ORIGIN', 'http://localhost:8000')

    # ── Admin ─────────────────────────────────────────────────────────────────
    ADMIN_USER = os.getenv('ADMIN_USER', 'admin')
    ADMIN_PASS = os.getenv('ADMIN_PASS', 'changeme')

    # ── Feature flags ─────────────────────────────────────────────────────────
    FORCE_HTTPS    = False
    STRICT_HSTS    = False

    # ── CSP ───────────────────────────────────────────────────────────────────
    CSP = {
        'default-src': ["'self'"],
        'script-src':  ["'self'", "'unsafe-inline'",
                        "https://cdn.tailwindcss.com",
                        "https://js.stripe.com",
                        "https://embed.tawk.to", "https://*.tawk.to",
                        "https://static.cloudflareinsights.com"],
        'style-src':   ["'self'", "'unsafe-inline'",
                        "https://fonts.googleapis.com",
                        "https://embed.tawk.to", "https://*.tawk.to"],
        'font-src':    ["'self'", "https://fonts.gstatic.com"],
        'img-src':     ["'self'", "data:", "https://*.tawk.to"],
        'connect-src': ["'self'", "https://api.stripe.com",
                        "https://*.tawk.to", "wss://*.tawk.to",
                        "https://va.tawk.to"],
        'frame-src':   ["'self'", "https://js.stripe.com",
                        "https://hooks.stripe.com"],
    }


class DevelopmentConfig(Config):
    DEBUG      = True
    TESTING    = False


class ProductionConfig(Config):
    DEBUG        = False
    TESTING      = False
    FORCE_HTTPS  = True
    STRICT_HSTS  = True


config = {
    'development': DevelopmentConfig,
    'production':  ProductionConfig,
    'default':     DevelopmentConfig,
}
