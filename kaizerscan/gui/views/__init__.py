"""The eight KaizerScan work surfaces."""

from __future__ import annotations

from .base import View
from .coverage_view import CoverageView
from .dashboard import DashboardView
from .exploits_view import ExploitsView
from .findings_view import FindingsView
from .reports_view import ReportsView
from .scan_view import ScanView
from .settings_view import SettingsView
from .traffic_view import TrafficView

VIEWS = [
    DashboardView, ScanView, TrafficView, FindingsView,
    ExploitsView, ReportsView, CoverageView, SettingsView,
]

__all__ = [
    "View", "VIEWS", "DashboardView", "ScanView", "TrafficView", "FindingsView",
    "ExploitsView", "ReportsView", "CoverageView", "SettingsView",
]
