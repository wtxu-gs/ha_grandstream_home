"""Constants for the Grandstream Home integration."""

DOMAIN = "grandstream_home"
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_PORT = "port"

# Webhook configuration items
CONF_STATUS_WEBHOOK_ID = "status_webhook_id"
CONF_COMMAND_WEBHOOK_ID = "command_webhook_id"

# Lock related constants
CONF_DOOR_ID = "door_id"
CONF_KEEP_UNLOCKED = "keep_unlocked"
CONF_UNLOCK_DURATION = "unlock_duration"

# RTSP configuration items
CONF_RTSP_ENABLE = "rtsp_enable"
CONF_RTSP_USERNAME = "rtsp_username"
CONF_RTSP_PASSWORD = "rtsp_password"

# Protocol configuration
CONF_USE_HTTPS = "use_https"
CONF_VERIFY_SSL = "verify_ssl"  # SSL certificate verification

DEFAULT_PORT = 443  # Default HTTPS port for GDS devices
DEFAULT_USERNAME = "gdsha"
DEFAULT_USERNAME_GNS = "admin"

# Device Types
CONF_DEVICE_TYPE = "device_type"
CONF_DEVICE_MODEL = "device_model"  # Original device model (GDS/GSC/GNS)
CONF_PRODUCT_MODEL = (
    "product_model"  # Specific product model (e.g., GDS3725, GDS3727, GSC3560)
)
CONF_FIRMWARE_VERSION = "firmware_version"  # Firmware version from discovery
DEVICE_TYPE_GDS = "GDS"
DEVICE_TYPE_GSC = "GSC"
DEVICE_TYPE_GNS_NAS = "GNS"
DEVICE_TYPE_GWN_SWITCH = "GWN_SWITCH"
DEVICE_TYPE_GWN_ROUTER = "GWN_ROUTER"
DEVICE_TYPE_GWN_AP = "GWN_AP"

# GWN device default username
DEFAULT_USERNAME_GWN = "admin"

# GWN Switch client blocking configuration
CONF_BLOCK_CLIENT = "block_client"

# Device Product Models
PRODUCT_GDS3722 = "GDS3722"
PRODUCT_GDS3725 = "GDS3725"
PRODUCT_GDS3726 = "GDS3726"
PRODUCT_GDS3726Q = "GDS3726Q"
PRODUCT_GDS3727 = "GDS3727"
PRODUCT_GDS3730 = "GDS3730"
PRODUCT_GDS3732 = "GDS3732"
PRODUCT_GSC3560 = "GSC3560"
PRODUCT_GSC3565 = "GSC3565"

# Webhook notifications are dispatched per config entry
SIGNAL_NOTIFICATION = f"{DOMAIN}_notification"

# Device type to available actions mapping
DEVICE_ACTIONS_MAP = {
    "GDS": ["reboot_device"],
    "GNS": ["reboot_device", "sleep_device", "wake_device", "shutdown_device"],
    "GWN_SWITCH": ["reboot_device"],
}

# GWN Switch device features
GWN_SWITCH_FEATURES = {
    "has_poe": True,
    "has_port_control": True,
    "has_mac_filter": True,
    "has_firmware_update": True,
}

# Default Port Settings
DEFAULT_HTTP_PORT = 5000
DEFAULT_HTTPS_PORT = 5001

# Version information
INTEGRATION_VERSION = "1.0.0"

# Coordinator settings
COORDINATOR_UPDATE_INTERVAL = 10  # seconds - How often to poll device status
COORDINATOR_GWN_SWITCH_UPDATE_INTERVAL = 30  # seconds - GWN Switch polling interval
COORDINATOR_GWN_SWITCH_FIRMWARE_CHECK_EVERY = 1  # firmware check every poll
COORDINATOR_ERROR_THRESHOLD = 3  # Max consecutive errors before marking unavailable
