"""The ASB push relay: holds the APNs key and forwards end-to-end encrypted pushes from brokers to the ASB Approver
app. Design: docs/proposals/app-store-release.md section 3; this implementation: relay/README.md."""

VERSION = "0.1.0"
PROTOCOL = 1               # the relay protocol this build speaks
MIN_BROKER_PROTOCOL = 1    # the oldest broker protocol it accepts
