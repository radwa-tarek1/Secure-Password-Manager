from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

from PyQt5.QtCore import QEvent, QObject, QTimer, Qt
from PyQt5.QtGui import QColor, QFont, QIcon
from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPlainTextEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from crypto import (
    KeyMaterial,
    make_master_verifier,
    make_password_fingerprint,
    new_salt,
    pbkdf2_derive,
    verify_master_verifier,
    encrypt_text,
    decrypt_text,
    PBKDF2_ITERATIONS,
)
from database import Database, VaultEntryRow
from password_tools import (
    StrengthResult,
    check_strength,
    check_offline_breach,
    entropy_for_generator,
    entropy_label,
    generate_password,
)
from security import (
    LockState,
    default_lock_state,
    is_breached,
    is_locked,
    load_breached_hashes,
    record_failed_attempt,
    reset_attempts,
)
from utils import b64d, b64e, clamp_int, get_app_data_dir, utc_now_iso


APP_STYLESHEET_DARK = """
QWidget { background-color: #0b0f19; color: #e5e7eb; font-family: "Segoe UI"; }
QMainWindow::separator { background: #1f2a44; width: 1px; height: 1px; }
QFrame#Sidebar { background-color: #0d1324; border-right: 1px solid #1f2a44; }
QListWidget { background-color: transparent; border: none; }
QListWidget::item { padding: 12px 12px; margin: 4px 8px; border-radius: 10px; }
QListWidget::item:selected { background: #111b33; border: 1px solid #10b981; }
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {
  background-color: #0f1a30; border: 1px solid #223155; border-radius: 10px; padding: 8px;
  selection-background-color: #10b981; selection-color: #0b0f19;
}
QPlainTextEdit { padding: 10px; }
QPushButton {
  background-color: #10b981;
  color: #071014;
  border: none;
  border-radius: 8px;
  padding: 10px 14px;
  font-weight: 600;
}
QPushButton:hover { background-color: #34d399; }
QPushButton:pressed { background-color: #059669; }
QPushButton:disabled { background-color: #1f2a44; color: #9aa4b2; }

QToolButton {
  background: #0f1a30;
  border: 1px solid #223155;
  border-radius: 8px;
  padding: 8px 10px;
}
QToolButton:hover { background: #132447; border: 1px solid #10b981; }
QToolButton:pressed { background: #0b1f3b; }
QGroupBox {
  border: 1px solid #1f2a44; border-radius: 12px; margin-top: 12px; padding: 10px;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; color: #cbd5e1; }
QTableWidget {
  background-color: #0d1324; border: 1px solid #1f2a44; border-radius: 12px; gridline-color: #1f2a44;
}
QHeaderView::section {
  background-color: #0f1a30; color: #cbd5e1; border: none; padding: 10px;
}
QTableWidget::item { padding: 6px; }
QTableWidget::item:selected { background-color: #111b33; }

QScrollBar:vertical { background: #0b0f19; width: 12px; margin: 0; }
QScrollBar::handle:vertical { background: #223155; border-radius: 6px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
"""


@dataclass
class Session:
    """Holds runtime session state after successful login."""

    km: KeyMaterial
    breached_hashes: Set[str]


def _msg_error(parent: QWidget, title: str, text: str) -> None:
    """Show an error dialog."""
    QMessageBox.critical(parent, title, text)


def _msg_info(parent: QWidget, title: str, text: str) -> None:
    """Show an info dialog."""
    QMessageBox.information(parent, title, text)


def _msg_warn(parent: QWidget, title: str, text: str) -> None:
    """Show a warning dialog."""
    QMessageBox.warning(parent, title, text)


def _confirm(parent: QWidget, title: str, text: str) -> bool:
    """Ask a Yes/No confirmation question."""
    return QMessageBox.question(parent, title, text, QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes


def _app_breached_path() -> Path:
    """Return the path to the breached list shipped with the app (in project folder)."""
    return Path(os.getcwd()) / "breached_passwords.txt"


class MasterSetupDialog(QDialog):
    """First-launch dialog to create the master password."""

    def __init__(self, db: Database, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Create Master Password")
        self.db = db

        self.pass1 = QLineEdit()
        self.pass1.setEchoMode(QLineEdit.Password)
        self.pass2 = QLineEdit()
        self.pass2.setEchoMode(QLineEdit.Password)
        self.strength_label = QLabel("Strength: —")
        self.strength_label.setStyleSheet("color: #cbd5e1;")

        self.show_cb = QCheckBox("Show password")
        self.show_cb.stateChanged.connect(self._toggle_show)

        btn = QPushButton("Create Vault")
        btn.clicked.connect(self._create)
        btn.setDefault(True)

        form = QFormLayout()
        form.addRow("Master password", self.pass1)
        form.addRow("Confirm password", self.pass2)
        form.addRow("", self.show_cb)
        form.addRow("", self.strength_label)

        w = QVBoxLayout()
        title = QLabel("Welcome to Secure Password Manager")
        title.setFont(QFont("Segoe UI", 13, QFont.Bold))
        subtitle = QLabel("Create a strong master password. It is never stored directly.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        w.addWidget(title)
        w.addWidget(subtitle)
        w.addSpacing(10)
        w.addLayout(form)
        w.addSpacing(10)
        w.addWidget(btn)
        self.setLayout(w)

        self.pass1.textChanged.connect(self._update_strength)
        self.raise_()
        self.activateWindow()

    def _toggle_show(self) -> None:
        """Toggle show/hide for password fields."""
        mode = QLineEdit.Normal if self.show_cb.isChecked() else QLineEdit.Password
        self.pass1.setEchoMode(mode)
        self.pass2.setEchoMode(mode)

    def _update_strength(self) -> None:
        """Update strength label based on current input."""
        res = check_strength(self.pass1.text())
        self.strength_label.setText(f"Strength: {res.label} ({res.score}/100)")

    def _create(self) -> None:
        """Create vault config (salt + verifier)."""
        p1 = self.pass1.text()
        p2 = self.pass2.text()
        if p1 != p2:
            _msg_error(self, "Mismatch", "Passwords do not match.")
            return
        res = check_strength(p1)
        if res.score < 60:
            if not _confirm(self, "Weak Master Password", "Your master password looks weak. Create anyway?"):
                return

        QApplication.setOverrideCursor(Qt.WaitCursor)
        self.strength_label.setText("Deriving encryption keys…")
        QApplication.processEvents()
        try:
            salt = new_salt()
            km = pbkdf2_derive(p1, salt, PBKDF2_ITERATIONS)
            verifier = make_master_verifier(km)
        finally:
            QApplication.restoreOverrideCursor()

        self.db.set_config("master_salt_b64", b64e(salt))
        self.db.set_config("master_verifier", verifier)
        self.db.set_config("pbkdf2_iterations", str(PBKDF2_ITERATIONS))
        self.db.set_config("lock_failed_attempts", "0")
        self.db.set_config("lock_until_epoch", "0")

        _msg_info(self, "Vault Created", "Your encrypted vault is ready.")
        self.accept()


class LoginDialog(QDialog):
    """Login dialog that enforces lockout after failed attempts."""

    def __init__(self, db: Database, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Unlock Vault")
        self.db = db
        self.session: Optional[Session] = None

        self.passw = QLineEdit()
        self.passw.setEchoMode(QLineEdit.Password)
        self.status = QLabel("")
        self.status.setStyleSheet("color: #9aa4b2;")
        self.show_cb = QCheckBox("Show password")
        self.show_cb.stateChanged.connect(self._toggle_show)

        btn = QPushButton("Unlock")
        btn.clicked.connect(self._unlock)
        btn.setDefault(True)

        form = QFormLayout()
        form.addRow("Master password", self.passw)
        form.addRow("", self.show_cb)
        form.addRow("", self.status)

        w = QVBoxLayout()
        title = QLabel("Secure Password Manager")
        title.setFont(QFont("Segoe UI", 13, QFont.Bold))
        subtitle = QLabel("Enter your master password to decrypt your vault.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        w.addWidget(title)
        w.addWidget(subtitle)
        w.addSpacing(10)
        w.addLayout(form)
        w.addSpacing(10)
        w.addWidget(btn)
        self.setLayout(w)

        self._refresh_status()
        self.raise_()
        self.activateWindow()

    def _toggle_show(self) -> None:
        """Toggle show/hide for password field."""
        self.passw.setEchoMode(QLineEdit.Normal if self.show_cb.isChecked() else QLineEdit.Password)

    def _get_lock_state(self) -> LockState:
        """Load lock state from database config."""
        fa = int(self.db.get_config("lock_failed_attempts") or "0")
        lu = float(self.db.get_config("lock_until_epoch") or "0")
        return LockState(failed_attempts=fa, lock_until_epoch=lu)

    def _set_lock_state(self, state: LockState) -> None:
        """Persist lock state to database config."""
        self.db.set_config("lock_failed_attempts", str(int(state.failed_attempts)))
        self.db.set_config("lock_until_epoch", str(float(state.lock_until_epoch)))

    def _refresh_status(self) -> None:
        """Update status label with lockout info."""
        st = self._get_lock_state()
        if is_locked(st):
            self.status.setText("Locked due to failed attempts. Please wait and try again.")
        else:
            self.status.setText("")

    def _unlock(self) -> None:
        """Validate master password by decrypting verifier token."""
        st = self._get_lock_state()
        if is_locked(st):
            _msg_warn(self, "Locked", "Too many failed attempts. Please wait and try again.")
            self._refresh_status()
            return

        salt_b64 = self.db.get_config("master_salt_b64")
        verifier = self.db.get_config("master_verifier")
        iters = int(self.db.get_config("pbkdf2_iterations") or str(PBKDF2_ITERATIONS))
        if not salt_b64 or not verifier:
            _msg_error(self, "Not Initialized", "Vault is not initialized. Please restart the app.")
            return

        QApplication.setOverrideCursor(Qt.WaitCursor)
        self.status.setText("Deriving keys and unlocking…")
        QApplication.processEvents()
        try:
            salt = b64d(salt_b64)
            km = pbkdf2_derive(self.passw.text(), salt, iters)
            if not verify_master_verifier(verifier, km):
                st2 = record_failed_attempt(st)
                self._set_lock_state(st2)
                self._refresh_status()
                _msg_error(self, "Invalid Password", "Master password is incorrect.")
                return
        finally:
            QApplication.restoreOverrideCursor()

        self._set_lock_state(reset_attempts(st))
        breached_hashes = load_breached_hashes(_app_breached_path())
        self.session = Session(km=km, breached_hashes=breached_hashes)
        self.accept()


class EntryDialog(QDialog):
    """Dialog for adding/editing/viewing a vault entry."""

    def __init__(
        self,
        session: Session,
        mode: str,
        parent: Optional[QWidget] = None,
        existing: Optional[Tuple[str, str, str, str, str]] = None,
    ) -> None:
        super().__init__(parent)
        self.session = session
        self.mode = mode  # "add" or "edit"
        self.setWindowTitle("Add Password" if mode == "add" else "Edit Password")

        self.website = QLineEdit()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password_indicator = QLabel("—")
        self.password_indicator.setMinimumWidth(70)
        self.password_indicator.setAlignment(Qt.AlignVCenter | Qt.AlignLeft)
        self.password_indicator.setStyleSheet("color: #9aa4b2; font-weight: 700;")
        self.category = QLineEdit()
        self.notes = QPlainTextEdit()

        self.show_cb = QCheckBox("Show password")
        self.show_cb.stateChanged.connect(self._toggle_show)

        self.strength = QLabel("Strength: —")
        self.strength.setStyleSheet("color: #9aa4b2;")

        self.breach = QLabel("")
        self.breach.setStyleSheet("color: #f59e0b;")

        self.password.textChanged.connect(self._update_checks)

        gen_btn = QToolButton()
        gen_btn.setText("Generate")
        gen_btn.clicked.connect(self._generate_quick)

        pass_row = QHBoxLayout()
        pass_row.addWidget(self.password)
        pass_row.addWidget(self.password_indicator)
        pass_row.addWidget(gen_btn)

        form = QFormLayout()
        form.addRow("Website", self.website)
        form.addRow("Username", self.username)
        form.addRow("Password", self._wrap(pass_row))
        form.addRow("", self.show_cb)
        form.addRow("Category", self.category)
        form.addRow("Notes", self.notes)
        form.addRow("", self.strength)
        form.addRow("", self.breach)

        self.save_btn = QPushButton("Save")
        self.save_btn.clicked.connect(self.accept)
        self.save_btn.setDefault(True)

        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)

        btns = QHBoxLayout()
        btns.addStretch(1)
        btns.addWidget(cancel_btn)
        btns.addWidget(self.save_btn)

        layout = QVBoxLayout()
        layout.addLayout(form)
        layout.addSpacing(8)
        layout.addLayout(btns)
        self.setLayout(layout)

        if existing:
            w, u, p, c, n = existing
            self.website.setText(w)
            self.username.setText(u)
            self.password.setText(p)
            self.category.setText(c)
            self.notes.setPlainText(n)

        self._update_checks()

    def _wrap(self, layout: QHBoxLayout) -> QWidget:
        """Wrap a layout into a QWidget for form rows."""
        w = QWidget()
        w.setLayout(layout)
        return w

    def _toggle_show(self) -> None:
        """Toggle show/hide for password field."""
        self.password.setEchoMode(QLineEdit.Normal if self.show_cb.isChecked() else QLineEdit.Password)

    def _generate_quick(self) -> None:
        """Generate a strong password quickly and set it."""
        try:
            self.password.setText(generate_password(length=18, use_upper=True, use_lower=True, use_numbers=True, use_symbols=True))
        except Exception as e:
            _msg_error(self, "Generator Error", str(e))

    def _update_checks(self) -> None:
        """Update strength and breach labels."""
        res = check_strength(self.password.text())
        self.strength.setText(f"Strength: {res.label} ({res.score}/100)")
        self._update_password_indicator(res)
        if check_offline_breach(self.password.text()):
            self.breach.setText("Warning: This password appears in the offline breached list.")
        else:
            self.breach.setText("")

    def _update_password_indicator(self, res: StrengthResult) -> None:
        """Update the permanent weak/medium/strong indicator next to the password field."""
        if res.score > 70:
            self.password_indicator.setText("🟢 Strong")
            self.password_indicator.setStyleSheet("color: #10b981; font-weight: 800;")
        elif res.score < 40:
            self.password_indicator.setText("🔴 Weak")
            self.password_indicator.setStyleSheet("color: #ef4444; font-weight: 800;")
        else:
            self.password_indicator.setText("🟡 Medium")
            self.password_indicator.setStyleSheet("color: #eab308; font-weight: 800;")

    def get_values(self) -> Tuple[str, str, str, str, str]:
        """Return entry values from the dialog."""
        return (
            self.website.text().strip(),
            self.username.text().strip(),
            self.password.text(),
            self.category.text().strip() or "General",
            self.notes.toPlainText().strip(),
        )


class DashboardPage(QWidget):
    """Dashboard page with quick stats."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.total_lbl = QLabel("0")
        self.sites_lbl = QLabel("0")
        self.usage_lbl = QLabel("0")
        self.dup_lbl = QLabel("0")

        for lbl in [self.total_lbl, self.sites_lbl, self.usage_lbl, self.dup_lbl]:
            lbl.setFont(QFont("Segoe UI", 18, QFont.Bold))

        grid = QGridLayout()
        grid.addWidget(self._card("Total Entries", self.total_lbl), 0, 0)
        grid.addWidget(self._card("Unique Websites", self.sites_lbl), 0, 1)
        grid.addWidget(self._card("Passwords Copied/Revealed", self.usage_lbl), 1, 0)
        grid.addWidget(self._card("Duplicate Password Groups", self.dup_lbl), 1, 1)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)

        self.top_box = QGroupBox("Most Used")
        self.top_list = QLabel("—")
        self.top_list.setStyleSheet("color: #cbd5e1;")
        vb = QVBoxLayout()
        vb.addWidget(self.top_list)
        self.top_box.setLayout(vb)

        layout = QVBoxLayout()
        title = QLabel("Dashboard")
        title.setFont(QFont("Segoe UI", 14, QFont.Bold))
        subtitle = QLabel("Overview of your vault activity.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(8)
        layout.addLayout(grid)
        layout.addSpacing(10)
        layout.addWidget(self.top_box)
        layout.addStretch(1)
        self.setLayout(layout)

    def _card(self, title: str, value_lbl: QLabel) -> QGroupBox:
        """Create a small stats card."""
        box = QGroupBox(title)
        v = QVBoxLayout()
        value_lbl.setStyleSheet("color: #e6e6e6;")
        v.addWidget(value_lbl)
        box.setLayout(v)
        return box

    def set_stats(self, total: int, sites: int, usage: int, dup_groups: int, top: List[Tuple[str, str, int]]) -> None:
        """Update dashboard stats."""
        self.total_lbl.setText(str(total))
        self.sites_lbl.setText(str(sites))
        self.usage_lbl.setText(str(usage))
        self.dup_lbl.setText(str(dup_groups))
        if not top:
            self.top_list.setText("—")
        else:
            lines = [f"{w} • {u}  (used {c}x)" for (w, u, c) in top]
            self.top_list.setText("\n".join(lines))


class GeneratorPage(QWidget):
    """Password generator page."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.length = QSpinBox()
        self.length.setRange(8, 64)
        self.length.setValue(18)

        self.cb_upper = QCheckBox("Uppercase (A-Z)")
        self.cb_lower = QCheckBox("Lowercase (a-z)")
        self.cb_num = QCheckBox("Numbers (0-9)")
        self.cb_sym = QCheckBox("Symbols (!@#...)")
        for cb in [self.cb_upper, self.cb_lower, self.cb_num, self.cb_sym]:
            cb.setChecked(True)
            cb.stateChanged.connect(self._update_entropy)

        self.length.valueChanged.connect(self._update_entropy)

        self.output = QLineEdit()
        self.output.setReadOnly(True)
        self.entropy_lbl = QLabel("Entropy: —")
        self.entropy_lbl.setStyleSheet("color: #9aa4b2;")

        gen_btn = QPushButton("Generate")
        gen_btn.clicked.connect(self._generate)

        copy_btn = QPushButton("Copy to Clipboard")
        copy_btn.clicked.connect(self._copy)

        form = QFormLayout()
        form.addRow("Length", self.length)
        form.addRow("", self.cb_upper)
        form.addRow("", self.cb_lower)
        form.addRow("", self.cb_num)
        form.addRow("", self.cb_sym)
        form.addRow("Generated Password", self.output)
        form.addRow("", self.entropy_lbl)

        layout = QVBoxLayout()
        title = QLabel("Password Generator")
        title.setFont(QFont("Segoe UI", 14, QFont.Bold))
        subtitle = QLabel("Create strong passwords with configurable options.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(8)
        layout.addLayout(form)
        layout.addSpacing(10)
        row = QHBoxLayout()
        row.addWidget(gen_btn)
        row.addWidget(copy_btn)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addStretch(1)
        self.setLayout(layout)
        self._update_entropy()

    def _entropy_bits(self) -> float:
        """Return entropy estimate based on current settings."""
        return entropy_for_generator(
            self.length.value(),
            self.cb_upper.isChecked(),
            self.cb_lower.isChecked(),
            self.cb_num.isChecked(),
            self.cb_sym.isChecked(),
        )

    def _update_entropy(self) -> None:
        """Update entropy label."""
        bits = self._entropy_bits()
        self.entropy_lbl.setText(f"Entropy: {bits:.1f} bits • {entropy_label(bits)}")

    def _generate(self) -> None:
        """Generate a password."""
        try:
            pwd = generate_password(
                length=self.length.value(),
                use_upper=self.cb_upper.isChecked(),
                use_lower=self.cb_lower.isChecked(),
                use_numbers=self.cb_num.isChecked(),
                use_symbols=self.cb_sym.isChecked(),
            )
            self.output.setText(pwd)
            self._update_entropy()
        except Exception as e:
            _msg_error(self, "Generator Error", str(e))

    def _copy(self) -> None:
        """Copy generated password to clipboard."""
        txt = self.output.text()
        if not txt:
            _msg_warn(self, "Nothing to Copy", "Generate a password first.")
            return
        QApplication.clipboard().setText(txt)
        _msg_info(self, "Copied", "Password copied to clipboard.")


class VaultPage(QWidget):
    """Vault page: list/search/filter entries."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search website, username, or notes...")
        self.category = QComboBox()
        self.category.addItem("All")

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Quality", "Website", "Username", "Category", "Last Modified", "Usage", "Notes"]
        )
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSortingEnabled(False)
        self.table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

        self.add_btn = QToolButton()
        self.add_btn.setText("Add")
        self.edit_btn = QToolButton()
        self.edit_btn.setText("Edit")
        self.del_btn = QToolButton()
        self.del_btn.setText("Delete")
        self.copy_btn = QToolButton()
        self.copy_btn.setText("Copy Password")
        self.reveal_btn = QToolButton()
        self.reveal_btn.setText("Reveal")

        top = QHBoxLayout()
        top.addWidget(QLabel("Search"))
        top.addWidget(self.search, 2)
        top.addWidget(QLabel("Category"))
        top.addWidget(self.category, 1)
        top.addStretch(1)
        top.addWidget(self.add_btn)
        top.addWidget(self.edit_btn)
        top.addWidget(self.del_btn)
        top.addWidget(self.copy_btn)
        top.addWidget(self.reveal_btn)

        layout = QVBoxLayout()
        title = QLabel("Vault")
        title.setFont(QFont("Segoe UI", 14, QFont.Bold))
        subtitle = QLabel("Your passwords are stored locally and encrypted at rest.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(8)
        layout.addLayout(top)
        layout.addWidget(self.table)
        self.setLayout(layout)

    def selected_id(self) -> Optional[int]:
        """Return selected entry ID, if any."""
        sel = self.table.selectedItems()
        if not sel:
            return None
        try:
            return int(self.table.item(sel[0].row(), 0).text())
        except Exception:
            return None

    def set_categories(self, categories: List[str]) -> None:
        """Set category dropdown items."""
        current = self.category.currentText() or "All"
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItem("All")
        for c in categories:
            self.category.addItem(c)
        idx = self.category.findText(current)
        self.category.setCurrentIndex(idx if idx >= 0 else 0)
        self.category.blockSignals(False)

    def set_rows(self, rows: List[VaultEntryRow], quality_map: Optional[dict] = None) -> None:
        """Populate table from vault rows."""
        quality_map = quality_map or {}
        self.table.setRowCount(0)
        for r in rows:
            i = self.table.rowCount()
            self.table.insertRow(i)
            self.table.setItem(i, 0, QTableWidgetItem(str(r.id)))
            qtext, qcolor = quality_map.get(r.id, ("—", "#9aa4b2"))
            qitem = QTableWidgetItem(str(qtext))
            qitem.setForeground(QColor(str(qcolor)))
            self.table.setItem(i, 1, qitem)
            self.table.setItem(i, 2, QTableWidgetItem(r.website))
            self.table.setItem(i, 3, QTableWidgetItem(r.username))
            self.table.setItem(i, 4, QTableWidgetItem(r.category))
            self.table.setItem(i, 5, QTableWidgetItem(r.last_modified))
            self.table.setItem(i, 6, QTableWidgetItem(str(r.usage_count)))
            notes_preview = (r.notes[:70] + "…") if len(r.notes) > 70 else r.notes
            self.table.setItem(i, 7, QTableWidgetItem(notes_preview))
        self.table.resizeColumnsToContents()


class SettingsPage(QWidget):
    """Settings page for security and backup."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.inactivity = QSpinBox()
        self.inactivity.setRange(1, 60)
        self.inactivity.setValue(5)
        self.inactivity.setSuffix(" min")

        self.clip_clear = QSpinBox()
        self.clip_clear.setRange(5, 60)
        self.clip_clear.setValue(15)
        self.clip_clear.setSuffix(" sec")

        self.export_btn = QPushButton("Export Encrypted Backup")
        self.import_btn = QPushButton("Import Encrypted Backup")
        self.reload_breach_btn = QPushButton("Reload Breached List")

        form = QFormLayout()
        form.addRow("Auto-lock after inactivity", self.inactivity)
        form.addRow("Clipboard auto-clear", self.clip_clear)
        form.addRow("", self.export_btn)
        form.addRow("", self.import_btn)
        form.addRow("", self.reload_breach_btn)

        layout = QVBoxLayout()
        title = QLabel("Settings")
        title.setFont(QFont("Segoe UI", 14, QFont.Bold))
        subtitle = QLabel("Privacy and security options.")
        subtitle.setStyleSheet("color: #9aa4b2;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(8)
        layout.addLayout(form)
        layout.addStretch(1)
        self.setLayout(layout)


class MainWindow(QMainWindow):
    """Main application window (sidebar + pages)."""

    def __init__(self, db: Database, session: Session) -> None:
        super().__init__()
        self.db = db
        self.session = session

        self.setWindowTitle("Secure Password Manager")
        self.setMinimumSize(1100, 700)

        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_last = ""
        self._clipboard_timer.timeout.connect(self._clear_clipboard_if_unchanged)

        self._inactivity_timer = QTimer(self)
        self._inactivity_timer.setSingleShot(True)
        self._inactivity_timer.timeout.connect(self._auto_lock)
        self._inactivity_minutes = 5
        self._clip_clear_seconds = 15

        root = QWidget()
        layout = QHBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.sidebar = QFrame()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar.setFixedWidth(220)
        sb = QVBoxLayout()
        sb.setContentsMargins(10, 16, 10, 16)
        brand = QLabel("SecurePM")
        brand.setFont(QFont("Segoe UI", 16, QFont.Bold))
        brand.setStyleSheet("color: #e6e6e6;")
        sb.addWidget(brand)
        sub = QLabel("Encrypted vault")
        sub.setStyleSheet("color: #9aa4b2;")
        sb.addWidget(sub)
        sb.addSpacing(10)

        self.nav = QListWidget()
        self.nav.setFocusPolicy(Qt.NoFocus)
        for name in ["Dashboard", "Vault", "Generator", "Settings"]:
            item = QListWidgetItem(name)
            self.nav.addItem(item)
        self.nav.setCurrentRow(0)
        self.nav.currentRowChanged.connect(self._on_nav)
        sb.addWidget(self.nav, 1)

        lock_btn = QPushButton("Lock Vault")
        lock_btn.clicked.connect(self._auto_lock)
        sb.addWidget(lock_btn)

        self.sidebar.setLayout(sb)

        self.pages = QStackedWidget()
        self.page_dashboard = DashboardPage()
        self.page_vault = VaultPage()
        self.page_gen = GeneratorPage()
        self.page_settings = SettingsPage()
        self.pages.addWidget(self.page_dashboard)
        self.pages.addWidget(self.page_vault)
        self.pages.addWidget(self.page_gen)
        self.pages.addWidget(self.page_settings)

        layout.addWidget(self.sidebar)
        layout.addWidget(self.pages, 1)
        root.setLayout(layout)
        self.setCentralWidget(root)

        self.page_vault.search.textChanged.connect(self.refresh_vault)
        self.page_vault.category.currentTextChanged.connect(self.refresh_vault)
        self.page_vault.add_btn.clicked.connect(self.add_entry)
        self.page_vault.edit_btn.clicked.connect(self.edit_entry)
        self.page_vault.del_btn.clicked.connect(self.delete_entry)
        self.page_vault.copy_btn.clicked.connect(self.copy_password)
        self.page_vault.reveal_btn.clicked.connect(self.reveal_password)

        self.page_settings.inactivity.valueChanged.connect(self._set_inactivity_minutes)
        self.page_settings.clip_clear.valueChanged.connect(self._set_clip_clear_seconds)
        self.page_settings.export_btn.clicked.connect(self.export_backup)
        self.page_settings.import_btn.clicked.connect(self.import_backup)
        self.page_settings.reload_breach_btn.clicked.connect(self.reload_breached_list)

        QApplication.instance().installEventFilter(self)
        self._restart_inactivity_timer()
        self.refresh_all()

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:
        """Reset inactivity timer on user interaction."""
        if event.type() in (QEvent.MouseMove, QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.Wheel):
            self._restart_inactivity_timer()
        return super().eventFilter(obj, event)

    def _restart_inactivity_timer(self) -> None:
        """Restart inactivity auto-lock timer."""
        ms = int(self._inactivity_minutes * 60 * 1000)
        self._inactivity_timer.start(ms)

    def _set_inactivity_minutes(self, v: int) -> None:
        """Set inactivity timer minutes."""
        self._inactivity_minutes = clamp_int(v, 1, 60)
        self._restart_inactivity_timer()

    def _set_clip_clear_seconds(self, v: int) -> None:
        """Set clipboard clear seconds."""
        self._clip_clear_seconds = clamp_int(v, 5, 60)

    def _on_nav(self, idx: int) -> None:
        """Navigate between pages."""
        self.pages.setCurrentIndex(idx)
        if idx in (0, 1):
            self.refresh_all()

    def refresh_all(self) -> None:
        """Refresh dashboard and vault views."""
        self.refresh_dashboard()
        self.refresh_vault()

    def refresh_dashboard(self) -> None:
        """Recompute and show dashboard stats."""
        s = self.db.stats()
        dup_groups = len(self.db.find_duplicate_fingerprints())
        self.page_dashboard.set_stats(
            total=s["total_entries"],
            sites=s["unique_sites"],
            usage=s["total_usage"],
            dup_groups=dup_groups,
            top=s["top_used"],
        )

    def refresh_vault(self) -> None:
        """Reload vault rows based on search/filter."""
        self.page_vault.set_categories(self.db.list_categories())
        rows = self.db.list_entries(search=self.page_vault.search.text(), category=self.page_vault.category.currentText())
        quality_map = {}
        for r in rows:
            try:
                pwd = decrypt_text(r.password_nonce, r.password_ciphertext, self.session.km)
                res = check_strength(pwd)
                if res.score > 70:
                    quality_map[r.id] = ("🟢 Strong", "#10b981")
                elif res.score < 40:
                    quality_map[r.id] = ("🔴 Weak", "#ef4444")
                else:
                    quality_map[r.id] = ("🟡 Medium", "#eab308")
            except Exception:
                quality_map[r.id] = ("⚠️", "#f59e0b")
        self.page_vault.set_rows(rows, quality_map=quality_map)

    def add_entry(self) -> None:
        """Add a new vault entry."""
        dlg = EntryDialog(self.session, mode="add", parent=self)
        if dlg.exec_() != QDialog.Accepted:
            return
        website, username, password_plain, category, notes = dlg.get_values()
        if not website or not username or not password_plain:
            _msg_error(self, "Missing Fields", "Website, Username, and Password are required.")
            return

        strength = check_strength(password_plain)
        if strength.score < 40:
            _msg_warn(self, "Weak Password", "This password looks weak. Consider generating a stronger one.")
        if check_offline_breach(password_plain):
            if not _confirm(self, "Breached Password", "This password is found in the breached list. Save anyway?"):
                return

        nonce_b64, ct_b64 = encrypt_text(password_plain, self.session.km)
        fp = make_password_fingerprint(password_plain, self.session.km)
        self.db.add_entry(website, username, nonce_b64, ct_b64, category, notes, fp)
        self.refresh_all()

    def _get_row_by_id(self, entry_id: int) -> Optional[VaultEntryRow]:
        """Find a row by ID using current filter (best-effort)."""
        rows = self.db.list_entries(search=self.page_vault.search.text(), category=self.page_vault.category.currentText())
        for r in rows:
            if r.id == entry_id:
                return r
        # fallback from whole table
        rows2 = self.db.list_entries(search="", category="All")
        for r in rows2:
            if r.id == entry_id:
                return r
        return None

    def edit_entry(self) -> None:
        """Edit the selected vault entry (decrypts only the selected password)."""
        entry_id = self.page_vault.selected_id()
        if entry_id is None:
            _msg_warn(self, "Select Entry", "Select an entry to edit.")
            return
        row = self._get_row_by_id(entry_id)
        if row is None:
            _msg_error(self, "Not Found", "Could not find the selected entry.")
            return
        try:
            pwd = decrypt_text(row.password_nonce, row.password_ciphertext, self.session.km)
        except Exception:
            _msg_error(self, "Decrypt Error", "Could not decrypt this entry. (Wrong key or corrupted data.)")
            return

        dlg = EntryDialog(
            self.session,
            mode="edit",
            parent=self,
            existing=(row.website, row.username, pwd, row.category, row.notes),
        )
        if dlg.exec_() != QDialog.Accepted:
            return
        website, username, password_plain, category, notes = dlg.get_values()
        if not website or not username or not password_plain:
            _msg_error(self, "Missing Fields", "Website, Username, and Password are required.")
            return

        if check_offline_breach(password_plain):
            if not _confirm(self, "Breached Password", "This password is found in the breached list. Save anyway?"):
                return

        nonce_b64, ct_b64 = encrypt_text(password_plain, self.session.km)
        fp = make_password_fingerprint(password_plain, self.session.km)
        self.db.update_entry(entry_id, website, username, nonce_b64, ct_b64, category, notes, fp)
        self.refresh_all()

    def delete_entry(self) -> None:
        """Delete the selected vault entry."""
        entry_id = self.page_vault.selected_id()
        if entry_id is None:
            _msg_warn(self, "Select Entry", "Select an entry to delete.")
            return
        if not _confirm(self, "Delete Entry", "Delete the selected entry? This cannot be undone."):
            return
        self.db.delete_entry(entry_id)
        self.refresh_all()

    def _set_clipboard_autoclear(self, text: str) -> None:
        """Copy to clipboard and auto-clear after 30 seconds."""
        QApplication.clipboard().setText(text)
        self._clipboard_last = text
        self.statusBar().showMessage("Password copied! Clipboard will be cleared in 30s for security.")
        QTimer.singleShot(30000, self._clear_clipboard_if_unchanged)

    def _clear_clipboard_if_unchanged(self) -> None:
        """Clear clipboard only if it still matches the last copied secret."""
        if QApplication.clipboard().text() == self._clipboard_last:
            QApplication.clipboard().clear()

    def copy_password(self) -> None:
        """Decrypt selected password and copy to clipboard (auto-clears)."""
        entry_id = self.page_vault.selected_id()
        if entry_id is None:
            _msg_warn(self, "Select Entry", "Select an entry first.")
            return
        row = self._get_row_by_id(entry_id)
        if row is None:
            _msg_error(self, "Not Found", "Could not find the selected entry.")
            return
        try:
            pwd = decrypt_text(row.password_nonce, row.password_ciphertext, self.session.km)
        except Exception:
            _msg_error(self, "Decrypt Error", "Could not decrypt this entry.")
            return
        self._set_clipboard_autoclear(pwd)
        self.db.increment_usage(entry_id)
        _msg_info(self, "Copied", "Password copied! Clipboard will be cleared in 30 seconds.")
        self.refresh_dashboard()

    def reveal_password(self) -> None:
        """Reveal selected password in a modal dialog (and count usage)."""
        entry_id = self.page_vault.selected_id()
        if entry_id is None:
            _msg_warn(self, "Select Entry", "Select an entry first.")
            return
        row = self._get_row_by_id(entry_id)
        if row is None:
            _msg_error(self, "Not Found", "Could not find the selected entry.")
            return
        try:
            pwd = decrypt_text(row.password_nonce, row.password_ciphertext, self.session.km)
        except Exception:
            _msg_error(self, "Decrypt Error", "Could not decrypt this entry.")
            return
        self.db.increment_usage(entry_id)
        self.refresh_dashboard()

        dlg = QDialog(self)
        dlg.setWindowTitle("Decrypted Password")
        lbl = QLabel("Password")
        out = QLineEdit()
        out.setText(pwd)
        out.setReadOnly(True)
        out.setEchoMode(QLineEdit.Password)
        show = QCheckBox("Show")
        show.stateChanged.connect(lambda: out.setEchoMode(QLineEdit.Normal if show.isChecked() else QLineEdit.Password))
        copy = QPushButton("Copy (Auto-clear)")
        copy.clicked.connect(lambda: self._set_clipboard_autoclear(pwd))
        close = QPushButton("Close")
        close.clicked.connect(dlg.accept)
        form = QFormLayout()
        form.addRow(lbl, out)
        form.addRow("", show)
        btns = QHBoxLayout()
        btns.addStretch(1)
        btns.addWidget(copy)
        btns.addWidget(close)
        layout = QVBoxLayout()
        layout.addLayout(form)
        layout.addLayout(btns)
        dlg.setLayout(layout)
        dlg.exec_()

    def reload_breached_list(self) -> None:
        """Reload breached hashes from file."""
        self.session.breached_hashes = load_breached_hashes(_app_breached_path())
        _msg_info(self, "Reloaded", "Breached password list reloaded.")

    def export_backup(self) -> None:
        """Export an encrypted backup file (.spmbackup)."""
        path, _ = QFileDialog.getSaveFileName(self, "Export Backup", str(get_app_data_dir()), "SecurePM Backup (*.spmbackup)")
        if not path:
            return
        rows = self.db.list_entries(search="", category="All")
        payload = {
            "version": 1,
            "exported_at": utc_now_iso(),
            "entries": [r.__dict__ for r in rows],
        }
        blob = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        nonce_b64, ct_b64 = encrypt_text(blob.decode("utf-8"), self.session.km)
        out = json.dumps({"nonce": nonce_b64, "ciphertext": ct_b64, "format": "SPM_BACKUP_V1"}, indent=2).encode("utf-8")
        Path(path).write_bytes(out)
        _msg_info(self, "Exported", "Encrypted backup exported successfully.")

    def import_backup(self) -> None:
        """Import an encrypted backup file and merge entries."""
        path, _ = QFileDialog.getOpenFileName(self, "Import Backup", str(get_app_data_dir()), "SecurePM Backup (*.spmbackup)")
        if not path:
            return
        try:
            obj = json.loads(Path(path).read_text(encoding="utf-8"))
            if obj.get("format") != "SPM_BACKUP_V1":
                raise ValueError("Unsupported backup format.")
            plain = decrypt_text(obj["nonce"], obj["ciphertext"], self.session.km)
            payload = json.loads(plain)
        except Exception as e:
            _msg_error(self, "Import Failed", f"Could not import backup: {e}")
            return

        imported = 0
        for ent in payload.get("entries", []):
            try:
                self.db.add_entry(
                    website=str(ent["website"]),
                    username=str(ent["username"]),
                    password_nonce=str(ent["password_nonce"]),
                    password_ciphertext=str(ent["password_ciphertext"]),
                    category=str(ent.get("category") or "General"),
                    notes=str(ent.get("notes") or ""),
                    password_fingerprint=str(ent.get("password_fingerprint") or ""),
                )
                imported += 1
            except Exception:
                continue
        _msg_info(self, "Imported", f"Imported {imported} entries from backup.")
        self.refresh_all()

    def _auto_lock(self) -> None:
        """Lock the vault by closing the main window."""
        _msg_info(self, "Locked", "Vault locked. Restart the app to unlock again.")
        self.close()


def apply_dark_mode(app: QApplication) -> None:
    """Apply a modern dark theme stylesheet."""
    app.setStyleSheet(APP_STYLESHEET_DARK)


def run_app() -> int:
    """Application entrypoint: initialize DB, master setup/login, then show main window."""
    app = QApplication([])
    apply_dark_mode(app)

    db = Database()
    try:
        if not db.is_initialized():
            setup = MasterSetupDialog(db)
            if setup.exec_() != QDialog.Accepted:
                return 0

        login = LoginDialog(db)
        if login.exec_() != QDialog.Accepted or not login.session:
            return 0

        w = MainWindow(db, login.session)
        w.show()
        return app.exec_()
    finally:
        db.close()