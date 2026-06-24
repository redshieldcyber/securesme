"""
RedShield Compliance OS — Application Factory
Single responsibility: wire extensions and blueprints together.
No business logic here — that lives in routes/ and engine/.

Usage:
    # Development
    FLASK_ENV=development flask run

    # Production (Gunicorn)
    gunicorn "app:create_app('production')" --bind 0.0.0.0:8000 --workers 4
"""

import os
import sys

from flask import jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from werkzeug.middleware.proxy_fix import ProxyFix

from config import config


def create_app(config_name: str = None) -> 'Flask':
    from flask import Flask

    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    cfg = config.get(config_name, config['default'])

    # Warn on insecure defaults
    if cfg.SECRET_KEY == 'dev-only-insecure-change-me':
        print('[WARNING] SECRET_KEY not set — using insecure default!',
              file=sys.stderr)
    if cfg.ADMIN_PASS == 'changeme':
        print('[WARNING] ADMIN_PASS not set — using default!', file=sys.stderr)

    app = Flask(__name__, template_folder='templates')
    app.config.from_object(cfg)

    # Trust proxy headers (nginx / load balancer)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # ── Ensure data directories exist ────────────────────────────────────────
    os.makedirs(os.path.dirname(cfg.DB_PATH), exist_ok=True)
    os.makedirs(cfg.REPORTS_DIR, exist_ok=True)

    # ── Extensions ───────────────────────────────────────────────────────────
    CORS(app, origins=[cfg.ALLOWED_ORIGIN], supports_credentials=True)

    Talisman(
        app,
        content_security_policy=cfg.CSP,
        force_https=cfg.FORCE_HTTPS,
        strict_transport_security=cfg.STRICT_HSTS,
        frame_options='DENY',
    )

    limiter = Limiter(
        app=app,
        key_func=get_remote_address,
        default_limits=["200 per day", "50 per hour"],
        storage_uri=cfg.REDIS_URL,
    )
    app.limiter = limiter  # store on app so blueprints can reference it

    # ── Auth (login manager lives in auth.py) ─────────────────────────────────
    from routes.auth import login_manager
    login_manager.init_app(app)

    # ── Blueprints ────────────────────────────────────────────────────────────
    from routes.public      import public_bp
    from routes.auth        import auth_bp
    from routes.dashboard   import dashboard_bp
    from routes.billing     import billing_bp
    from routes.admin       import admin_bp
    from routes.compliance_routes import compliance_bp

    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(billing_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(compliance_bp)

    # ── Rate limit decorators on specific routes ──────────────────────────────
    limiter.limit("10 per minute")(
        app.view_functions['auth.login_page']
    )
    limiter.limit("5 per hour")(
        app.view_functions['auth.register']
    )
    limiter.limit("20 per hour")(
        app.view_functions['dashboard.add_target']
    )
    limiter.limit("100 per day")(
        app.view_functions['dashboard.run_scan']
    )
    limiter.limit("120 per minute")(
        app.view_functions['dashboard.get_status']
    )
    limiter.limit("120 per minute")(
        app.view_functions['dashboard.scan_usage']
    )
    limiter.limit("20 per minute")(
        app.view_functions['dashboard.download_report']
    )
    limiter.limit("5 per hour")(
        app.view_functions['public.submit_contact']
    )
    limiter.limit("5 per hour")(
        app.view_functions['billing.billing_checkout']
    )

    # ── Compliance AJAX endpoints — exempt from default 50/hour global limit ──
    # Users click through hundreds of controls in one sitting.
    # The respond endpoint needs a high per-minute limit, not a daily cap.
    limiter.limit("600 per hour; 30 per second")(
        app.view_functions['compliance.respond']
    )
    limiter.limit("300 per hour")(
        app.view_functions['compliance.scores_api']
    )
    limiter.limit("300 per hour")(
        app.view_functions['compliance.unified_api']
    )
    # ── Evidence, audit, readiness — moderate limits ──────────────────────────
    limiter.limit("200 per hour")(
        app.view_functions['compliance.evidence_library']
    )
    limiter.limit("60 per hour")(
        app.view_functions['compliance.upload_evidence']
    )
    limiter.limit("200 per hour")(
        app.view_functions['compliance.audit_log']
    )
    limiter.limit("100 per hour")(
        app.view_functions['compliance.certification_readiness']
    )

    # ── Error handlers ────────────────────────────────────────────────────────
    @app.errorhandler(429)
    def ratelimit_handler(e):
        from flask import request as flask_request
        from flask_login import current_user

        # Compliance AJAX endpoints get a plain, non-scan message
        is_compliance_ajax = flask_request.path.startswith('/compliance/')

        try:
            limit_val  = current_user.scan_limit  if current_user.is_authenticated else 10
            plan_label = current_user.plan_label   if current_user.is_authenticated else 'Free'
            is_paid    = current_user.is_paid      if current_user.is_authenticated else False
        except Exception:
            limit_val, plan_label, is_paid = 10, 'Free', False

        if is_compliance_ajax:
            return jsonify({
                "error":   "rate_limited",
                "message": "Too many requests — please slow down slightly and try again.",
            }), 429

        return jsonify({
            "error":       "rate_limited",
            "title":       "Daily Scan Limit Reached",
            "message":     (f"Your {plan_label} plan allows {limit_val} scans per day. "
                            f"{'Upgrade your plan to scan more.' if not is_paid else 'Limit resets at midnight UTC.'}"),
            "limit":       limit_val,
            "is_paid":     is_paid,
            "upgrade_url": "/billing",
        }), 429

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Not found"}), 404

    @app.errorhandler(500)
    def internal_error(e):
        print(f'[ERROR] 500: {e}')
        return jsonify({"error": "Internal server error"}), 500

    return app


# ── Entry point (dev only) ────────────────────────────────────────────────────
if __name__ == '__main__':
    app = create_app('development')
    app.run(host='0.0.0.0', port=5000, debug=True)
