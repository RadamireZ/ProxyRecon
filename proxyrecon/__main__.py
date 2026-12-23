"""CLI di ProxyRecon.

  proxyrecon serve   [--config FILE]   pannello web + gestione del proxy (servizio systemd)
                                       all'avvio applica gli stati di [scopes] del config
  proxyrecon cleanup [--config FILE]   rimuove le regole iptables rimaste (es. dopo un crash)
  proxyrecon gen-ca  [--config FILE]   genera la CA di mitmproxy se non esiste e ne stampa il percorso
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys

from proxyrecon.config import load_config


def cmd_serve(cfg) -> None:
    from werkzeug.serving import make_server

    from proxyrecon.controller import ProxyController
    from proxyrecon.web import create_app

    controller = ProxyController(cfg)
    controller.boot()

    server = make_server(cfg.web.listen, cfg.web.port, create_app(cfg, controller), threaded=True)

    def shutdown(signum, _frame):
        logging.info("Segnale %s: spengo proxy e pannello", signum)
        controller.poweroff()
        # shutdown() attende la fine di serve_forever: va chiamato da un altro thread.
        import threading
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    logging.info("Pannello web su http://%s:%s", cfg.web.listen, cfg.web.port)
    try:
        server.serve_forever()
    finally:
        controller.poweroff()


def cmd_cleanup(_cfg) -> None:
    from proxyrecon import netredirect

    netredirect.remove()
    print("Regole PROXYRECON_* rimosse")


def cmd_gen_ca(cfg) -> None:
    from mitmproxy.certs import CertStore

    cfg.confdir.mkdir(parents=True, exist_ok=True)
    CertStore.from_store(cfg.confdir, "mitmproxy", 2048)
    print(cfg.ca_cert_path)


def main() -> None:
    parser = argparse.ArgumentParser(prog="proxyrecon", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["serve", "cleanup", "gen-ca"])
    parser.add_argument("--config", "-c", help="file TOML (default /etc/proxyrecon/config.toml se esiste)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    {"serve": cmd_serve, "cleanup": cmd_cleanup, "gen-ca": cmd_gen_ca}[args.command](cfg)


if __name__ == "__main__":
    sys.exit(main())
