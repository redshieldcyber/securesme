"""
RedShield Compliance OS — Billing Routes
Handles: billing page, Stripe checkout, customer portal, webhook, success.
"""

import os
from datetime import datetime

import stripe
from flask import (Blueprint, render_template, redirect, url_for,
                   request, jsonify, current_app)
from flask_login import login_required, current_user

billing_bp = Blueprint('billing', __name__)

# Plan ID mapping — each plan has its own Stripe price
PLAN_PRICE_MAP = {
    'starter':    'STRIPE_PRICE_STARTER',
    'business':   'STRIPE_PRICE_BUSINESS',
    'compliance': 'STRIPE_PRICE_COMPLIANCE',
}


def _get_db():
    import sqlite3
    conn = sqlite3.connect(current_app.config['DB_PATH'])
    conn.row_factory = sqlite3.Row
    return conn


def _stripe():
    stripe.api_key = current_app.config['STRIPE_SECRET_KEY']
    return stripe


# =============================================================================
# BILLING PAGE
# =============================================================================

@billing_bp.route('/billing')
@login_required
def billing_page():
    return render_template('billing.html',
        user=current_user,
        plan=current_user.plan,
        plan_label=current_user.plan_label,
        is_pro=current_user.is_pro,
        is_paid=current_user.is_paid,
        scan_limit=current_user.scan_limit,
        stripe_key=current_app.config.get('STRIPE_PUBLISHABLE_KEY', ''),
    )


# =============================================================================
# CHECKOUT
# =============================================================================

@billing_bp.route('/billing/checkout', methods=['POST'])
@login_required
def billing_checkout():
    s = _stripe()
    if not s.api_key:
        return jsonify({"error": "Stripe not configured"}), 503

    # Determine which plan the user is subscribing to
    plan_id   = request.form.get('plan_id', 'starter')
    price_key = PLAN_PRICE_MAP.get(plan_id, 'STRIPE_PRICE_STARTER')
    price_id  = current_app.config.get(price_key, '')

    if not price_id:
        return jsonify({"error": f"No price configured for plan: {plan_id}"}), 503
    if current_user.is_paid:
        return redirect(url_for('billing.billing_portal'))

    try:
        conn = _get_db()
        row  = conn.execute(
            "SELECT stripe_customer_id FROM organizations WHERE id=?",
            (current_user.org_id,)
        ).fetchone()
        conn.close()
        customer_id = row['stripe_customer_id'] if row else None

        kwargs = dict(
            mode='subscription',
            line_items=[{'price': price_id, 'quantity': 1}],
            success_url=current_app.config['STRIPE_SUCCESS_URL']
                        + '?session_id={CHECKOUT_SESSION_ID}',
            cancel_url=current_app.config['STRIPE_CANCEL_URL'],
            client_reference_id=str(current_user.org_id),
            metadata={'org_id': str(current_user.org_id), 'plan': plan_id},
            allow_promotion_codes=True,
        )
        if customer_id:
            kwargs['customer'] = customer_id
        else:
            kwargs['customer_email'] = current_user.email

        session = s.checkout.Session.create(**kwargs)
        return redirect(session.url, code=303)

    except stripe.error.StripeError as e:
        print(f'[ERROR] Stripe checkout: {e}')
        return render_template('billing.html',
            user=current_user, plan=current_user.plan,
            is_pro=current_user.is_pro,
            stripe_key=current_app.config.get('STRIPE_PUBLISHABLE_KEY', ''),
            error="Payment provider error. Please try again."
        ), 500


# =============================================================================
# CUSTOMER PORTAL
# =============================================================================

@billing_bp.route('/billing/portal', methods=['GET', 'POST'])
@login_required
def billing_portal():
    s = _stripe()
    if not s.api_key:
        return redirect(url_for('billing.billing_page'))
    try:
        conn = _get_db()
        row  = conn.execute(
            "SELECT stripe_customer_id FROM organizations WHERE id=?",
            (current_user.org_id,)
        ).fetchone()
        conn.close()
        if not row or not row['stripe_customer_id']:
            return redirect(url_for('billing.billing_page'))

        portal = s.billing_portal.Session.create(
            customer=row['stripe_customer_id'],
            return_url=url_for('billing.billing_page', _external=True),
        )
        return redirect(portal.url, code=303)
    except stripe.error.StripeError as e:
        print(f'[ERROR] Stripe portal: {e}')
        return redirect(url_for('billing.billing_page'))


# =============================================================================
# SUCCESS PAGE
# =============================================================================

@billing_bp.route('/billing/success')
@login_required
def billing_success():
    return render_template('billing.html',
        user=current_user,
        plan=current_user.plan,
        plan_label=current_user.plan_label,
        is_pro=current_user.is_pro,
        is_paid=current_user.is_paid,
        scan_limit=current_user.scan_limit,
        stripe_key=current_app.config.get('STRIPE_PUBLISHABLE_KEY', ''),
        success="Payment successful! Your plan is now active.",
    )


# =============================================================================
# STRIPE WEBHOOK
# =============================================================================

@billing_bp.route('/billing/webhook', methods=['POST'])
def stripe_webhook():
    s       = _stripe()
    payload = request.get_data()
    sig     = request.headers.get('Stripe-Signature', '')

    try:
        event = s.Webhook.construct_event(
            payload, sig, current_app.config['STRIPE_WEBHOOK_SECRET']
        )
    except stripe.error.SignatureVerificationError:
        print('[WARNING] Stripe webhook signature verification failed')
        return jsonify({"error": "Invalid signature"}), 400
    except Exception as e:
        print(f'[ERROR] Webhook parse error: {e}')
        return jsonify({"error": "Webhook error"}), 400

    etype = event['type']
    data  = event['data']['object']
    now   = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    try:
        conn = _get_db()

        if etype == 'checkout.session.completed':
            org_id      = (data.get('metadata', {}).get('org_id')
                           or data.get('client_reference_id'))
            plan        = data.get('metadata', {}).get('plan', 'starter')
            customer_id = data.get('customer')
            sub_id      = data.get('subscription')
            if org_id:
                conn.execute(
                    """UPDATE organizations
                       SET plan=?, stripe_customer_id=?, stripe_subscription_id=?,
                           paid_at=?, plan_expires_at=NULL
                       WHERE id=?""",
                    (plan, customer_id, sub_id, now, int(org_id))
                )
                conn.commit()
                print(f'[INFO] Org {org_id} activated plan={plan}')

        elif etype == 'customer.subscription.deleted':
            sub_id = data.get('id')
            conn.execute(
                """UPDATE organizations
                   SET plan='free', plan_expires_at=?, stripe_subscription_id=NULL
                   WHERE stripe_subscription_id=?""",
                (now, sub_id)
            )
            conn.commit()
            print(f'[INFO] Subscription {sub_id} cancelled — downgraded to free')

        elif etype == 'invoice.payment_failed':
            sub_id = data.get('subscription')
            print(f'[WARNING] Payment failed for subscription {sub_id}')

        conn.close()

    except Exception as e:
        print(f'[ERROR] Webhook handler: {e}')
        return jsonify({"error": "Handler error"}), 500

    return jsonify({"status": "ok"})
