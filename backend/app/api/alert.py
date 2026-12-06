"""Single-alert alias module for backward compatibility."""

from app.api.alerts import get_alert_detail, patch_alert, router

__all__ = ["router", "get_alert_detail", "patch_alert"]
