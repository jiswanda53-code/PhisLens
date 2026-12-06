"""Desktop application startup."""

from phishlens.controller import PhishLensController
from phishlens.ui.main_window import MainWindow


def main() -> None:
    """Start the PhishLens desktop application."""
    window = MainWindow(PhishLensController())
    window.mainloop()

