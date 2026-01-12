import os
from celery import Celery
from scanner import RedShieldScanner

# REDIS_URL comes from Docker Compose environment variables
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@celery.task(name='tasks.execute_security_scan')
def execute_security_scan(target):
    try:
        scanner = RedShieldScanner(target)
        return scanner.run_full_scan()
    except Exception as e:
        return {"error": str(e), "status": "failed"}