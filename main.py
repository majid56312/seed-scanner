# main.py — Kivy version of Seed Generator + Scanner v12.0
import os
import sys
import threading
import time
import secrets
import hashlib
import hmac
import struct
from pathlib import Path

from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.label import Label
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.tabbedpanel import TabbedPanel, TabbedPanelItem
from kivy.uix.spinner import Spinner
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.utils import platform

if platform == "android":
    from android.permissions import request_permissions, Permission
    request_permissions([Permission.WRITE_EXTERNAL_STORAGE,
                         Permission.READ_EXTERNAL_STORAGE])

import requests

try:
    from mnemonic import Mnemonic
    MNEMONIC_OK = True
except ImportError:
    MNEMONIC_OK = False

try:
    from bip_utils import (Bip32Secp256k1, Bip39SeedGenerator,
                           Bip44, Bip44Changes, Bip44Coins,
                           Secp256k1PrivateKey, Bip39Languages)
    from bip_utils.bip.bip39.bip39_mnemonic_utils import Bip39WordsListGetter
    BIP_OK = True
except ImportError:
    BIP_OK = False

try:
    import base58
    B58_OK = True
except ImportError:
    B58_OK = False

try:
    from nacl.signing import SigningKey
    NACL_OK = True
except ImportError:
    NACL_OK = False

SWIFTNODES_KEY = "sn_0cYZxK1ro02c6VD2gstkzciyJ94f5EKh"

if platform == "android":
    OUTPUT_BASE = "/sdcard/SeedScanner"
else:
    OUTPUT_BASE = str(Path.home() / "SeedScanner")

try:
    Path(OUTPUT_BASE).mkdir(parents=True, exist_ok=True)
except Exception:
    pass

if BIP_OK:
    try:
        _WL = Bip39WordsListGetter().GetByLanguage(Bip39Languages.ENGLISH)
        BIP39_WORDS = [_WL.GetWordAtIdx(i) for i in range(_WL.Length())]
        BIP39_WORD_COUNT = len(BIP39_WORDS)
    except Exception:
        BIP39_WORDS = []
        BIP39_WORD_COUNT = 0
else:
    BIP39_WORDS = []
    BIP39_WORD_COUNT = 0


def keccak256(data):
    from bip_utils.utils.crypto import Keccak256
    return Keccak256.QuickDigest(data)


def child_priv(root, path):
    node = root
    for seg in path.split("/")[1:]:
        if seg.endswith("'"):
            node = node.ChildKey(int(seg[:-1]) + 0x80000000)
        else:
            node = node.ChildKey(int(seg))
    return node.PrivateKey().Raw().ToBytes()


def evm_addr(priv):
    pub = Secp256k1PrivateKey.FromBytes(priv).PublicKey()
    d = keccak256(pub.RawUncompressed().ToBytes()[1:])
    return "0x" + d[-20:].hex()


def derive_evm(seed, n):
    root = Bip32Secp256k1.FromSeed(seed)
    out = []
    for i in range(n):
        p = f"m/44'/60'/0'/0/{i}"
        out.append({"path": p, "address": evm_addr(child_priv(root, p))})
    return out


def get_eth_balance(session, addr):
    payload = {"jsonrpc": "2.0", "id": 1,
               "method": "eth_getBalance",
               "params": [addr, "latest"]}
    for rpc in [
        f"https://rpc.swiftnodes.io/rpc/eth?key={SWIFTNODES_KEY}",
        "https://ethereum-rpc.publicnode.com",
        "https://rpc.ankr.com/eth",
        "https://1rpc.io/eth",
    ]:
        try:
            r = session.post(rpc, json=payload, timeout=(4, 8))
            r.raise_for_status()
            j = r.json()
            if "result" in j and j["result"]:
                return int(j["result"], 16) / 1e18
        except Exception:
            continue
    return None


class SeedScannerApp(App):
    def build(self):
        self.title = "Seed Generator + Scanner"
        self.tabs = TabbedPanel(do_default_tab=False)

        tab1 = TabbedPanelItem(text="تولید")
        tab1.add_widget(self._build_generate_tab())
        self.tabs.add_widget(tab1)

        tab2 = TabbedPanelItem(text="اسکن")
        tab2.add_widget(self._build_scan_tab())
        self.tabs.add_widget(tab2)

        tab3 = TabbedPanelItem(text="درباره")
        tab3.add_widget(self._build_about_tab())
        self.tabs.add_widget(tab3)

        self.tabs.default_tab = tab1
        return self.tabs

    def _build_generate_tab(self):
        layout = BoxLayout(orientation="vertical", padding=10, spacing=8)
        layout.add_widget(Label(text="تولید ترکیب‌های تصادفی BIP39",
                                size_hint_y=None, height=30))

        grid = GridLayout(cols=2, spacing=5, size_hint_y=None, height=120)
        grid.add_widget(Label(text="۱۲ کلمه‌ای:"))
        self.count_12 = TextInput(text="100", multiline=False)
        grid.add_widget(self.count_12)
        grid.add_widget(Label(text="۲۴ کلمه‌ای:"))
        self.count_24 = TextInput(text="100", multiline=False)
        grid.add_widget(self.count_24)
        layout.add_widget(grid)

        self.btn_gen = Button(text="تولید فایل‌ها",
                              size_hint_y=None, height=50)
        self.btn_gen.bind(on_press=self._on_generate)
        layout.add_widget(self.btn_gen)

        self.gen_status = Label(text="آماده", size_hint_y=None, height=30)
        layout.add_widget(self.gen_status)
        return layout

    def _build_scan_tab(self):
        layout = BoxLayout(orientation="vertical", padding=10, spacing=8)
        layout.add_widget(Label(text="اسکن چند-شبکه‌ای",
                                size_hint_y=None, height=30))

        grid = GridLayout(cols=2, spacing=5, size_hint_y=None, height=180)
        grid.add_widget(Label(text="فایل سید:"))
        self.phrase_file_input = TextInput(
            text=f"{OUTPUT_BASE}/combinations_12.txt", multiline=False)
        grid.add_widget(self.phrase_file_input)

        grid.add_widget(Label(text="تعداد آدرس:"))
        self.naddr = TextInput(text="3", multiline=False)
        grid.add_widget(self.naddr)

        grid.add_widget(Label(text="شبکه:"))
        self.net_spinner = Spinner(
            text="Ethereum",
            values=["Ethereum"])
        grid.add_widget(self.net_spinner)
        layout.add_widget(grid)

        self.btn_scan = Button(text="شروع اسکن",
                               size_hint_y=None, height=50)
        self.btn_scan.bind(on_press=self._on_scan)
        layout.add_widget(self.btn_scan)

        self.scan_status = Label(text="آماده",
                                 size_hint_y=None, height=30)
        layout.add_widget(self.scan_status)

        scroll = ScrollView()
        self.results_text = TextInput(readonly=True, size_hint_y=None,
                                      height=200)
        self.results_text.bind(
            minimum_height=self.results_text.setter("height"))
        scroll.add_widget(self.results_text)
        layout.add_widget(scroll)
        return layout

    def _build_about_tab(self):
        layout = BoxLayout(orientation="vertical", padding=10, spacing=8)
        text = (
            "Seed Generator + Scanner\n\n"
            "قابلیت‌ها:\n"
            "• تولید ترکیب‌های ۱۲ و ۲۴ کلمه‌ای BIP39\n"
            "• اسکن Ethereum\n"
            "• SwiftNodes + RPCهای عمومی\n\n"
            "پوشه خروجی: " + OUTPUT_BASE + "\n\n"
            "⚠ فقط برای کیف پول شخصی شماست."
        )
        layout.add_widget(Label(text=text, halign="left",
                                valign="top"))
        return layout

    def _on_generate(self, instance):
        try:
            n12 = int(self.count_12.text or "0")
            n24 = int(self.count_24.text or "0")
        except ValueError:
            self.gen_status.text = "خطا: عدد نامعتبر"
            return
        if n12 < 0 or n24 < 0 or (n12 == 0 and n24 == 0):
            self.gen_status.text = "خطا: عدد نامعتبر"
            return
        self.btn_gen.disabled = True
        self.gen_status.text = "در حال تولید..."
        threading.Thread(target=self._generate_worker,
                         args=(n12, n24), daemon=True).start()

    def _generate_worker(self, n12, n24):
        try:
            Path(OUTPUT_BASE).mkdir(parents=True, exist_ok=True)
            if n12 > 0:
                with open(f"{OUTPUT_BASE}/combinations_12.txt",
                          "w", encoding="utf-8") as f:
                    for _ in range(n12):
                        f.write(self._generate_combo(12) + "\n")
            if n24 > 0:
                with open(f"{OUTPUT_BASE}/combinations_24.txt",
                          "w", encoding="utf-8") as f:
                    for _ in range(n24):
                        f.write(self._generate_combo(24) + "\n")
            Clock.schedule_once(
                lambda dt: self._gen_done(n12, n24), 0)
        except Exception as e:
            Clock.schedule_once(
                lambda dt: self._gen_error(str(e)), 0)

    def _generate_combo(self, words_count):
        if BIP39_WORD_COUNT == 0:
            return ""
        chunk_size = BIP39_WORD_COUNT // words_count
        chosen = []
        used = set()
        for i in range(words_count):
            start = i * chunk_size
            end = (start + chunk_size if i < words_count - 1
                   else BIP39_WORD_COUNT)
            for _ in range(50):
                idx = start + secrets.randbelow(end - start)
                word = BIP39_WORDS[idx]
                if word not in used:
                    used.add(word)
                    chosen.append(word)
                    break
            else:
                while True:
                    word = BIP39_WORDS[secrets.randbelow(BIP39_WORD_COUNT)]
                    if word not in used:
                        used.add(word)
                        chosen.append(word)
                        break
        for i in range(len(chosen) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            chosen[i], chosen[j] = chosen[j], chosen[i]
        return " ".join(chosen)

    def _gen_done(self, n12, n24):
        self.btn_gen.disabled = False
        self.gen_status.text = f"تمام شد ✅ {n12}+{n24} سید"

    def _gen_error(self, msg):
        self.btn_gen.disabled = False
        self.gen_status.text = f"خطا: {msg}"

    def _on_scan(self, instance):
        self.btn_scan.disabled = True
        self.scan_status.text = "در حال اسکن..."
        self.results_text.text = ""
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        try:
            file_path = self.phrase_file_input.text.strip()
            if not Path(file_path).is_file():
                Clock.schedule_once(
                    lambda dt: self._scan_error("فایل سید پیدا نشد"), 0)
                return
            naddr = int(self.naddr.text or "3")
            session = requests.Session()
            mn = Mnemonic("english")
            found = 0
            checked = 0
            with open(file_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if not mn.check(line):
                        continue
                    seed = Bip39SeedGenerator(line).Generate()
                    addrs = derive_evm(seed, naddr)
                    for it in addrs:
                        checked += 1
                        bal = get_eth_balance(session, it["address"])
                        if bal is not None and bal > 0:
                            found += 1
                            Clock.schedule_once(
                                lambda dt, x=(line, it["address"], bal):
                                self._append_result(x), 0)
            Clock.schedule_once(
                lambda dt: self._scan_done(checked, found), 0)
            session.close()
        except Exception as e:
            Clock.schedule_once(
                lambda dt: self._scan_error(str(e)), 0)

    def _append_result(self, x):
        phrase, addr, bal = x
        self.results_text.text += (
            f"{addr} — {bal} ETH\n"
            f"عبارت: {phrase[:40]}...\n\n")

    def _scan_done(self, checked, found):
        self.btn_scan.disabled = False
        self.scan_status.text = f"پایان | بررسی: {checked} | نتیجه: {found}"

    def _scan_error(self, msg):
        self.btn_scan.disabled = False
        self.scan_status.text = f"خطا: {msg}"


if __name__ == "__main__":
    SeedScannerApp().run()
