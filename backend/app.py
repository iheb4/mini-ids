"""Interface web du Mini-IDS.

    python app.py       ouvre http://127.0.0.1:5000 dans le navigateur

Trois pages : Surveillance, Règles et Résultats. Le HTML est dans frontend/templates.
"""

import json
import threading
import webbrowser

from flask import Flask, redirect, render_template, request
from markupsafe import escape

from mini_ids import IDSError
from mini_ids.capture import list_interfaces
from mini_ids.controller import IDSController
from mini_ids.paths import CAPTURES_DIR, FRONTEND, IDS_RESULTS, MODEL_RESULTS, RULES_FILE
from mini_ids.rules import RuleLoader

app = Flask(__name__, template_folder=FRONTEND / "templates", static_folder=FRONTEND / "static")


class Session:
    """L'analyse en cours. L'IDS tourne dans un thread : la page répond pendant ce temps."""

    def __init__(self):
        self.ids = None
        self.source = ""
        self.running = False
        self.error = ""

    def start(self, source, **options):
        """Lance l'IDS sur une carte réseau ou un fichier."""
        self.source, self.error, self.running = source, "", True
        try:
            self.ids = IDSController(**options)
            threading.Thread(target=self.run, daemon=True).start()
        except IDSError as error:
            self.error, self.running = str(error), False

    def run(self):
        """Dans le thread : surveille jusqu'à la fin du fichier ou au bouton « Arrêter »."""
        try:
            self.ids.run()
        except IDSError as error:
            self.error = str(error)
        self.running = False


session = Session()


@app.errorhandler(IDSError)
def show_error(error):
    """Affiche une erreur prévue, par exemple un rules.yaml incorrect."""
    return f"<p>{escape(error)}</p>", 500


@app.get("/")
def watch_page():
    """Page Surveillance."""
    return render_template("surveillance.html", session=session, captures=list_captures(),
                           cards=list_interfaces())


@app.post("/analyser")
def analyse_file():
    """Bouton « Analyser »."""
    name = request.form["capture"]
    if name in list_captures() and not session.running:
        session.start(name, read_pcap=CAPTURES_DIR / name)
    return redirect("/")


@app.post("/ecouter")
def listen():
    """Bouton « Écouter »."""
    if not session.running:
        session.start(request.form["carte"], iface=request.form["carte"])
    return redirect("/")


@app.post("/arreter")
def stop():
    """Bouton « Arrêter »."""
    if session.running:
        session.ids.stop()
    return redirect("/")


@app.get("/regles")
def rules_page():
    """Page Règles."""
    return render_template("regles.html", rules=RuleLoader(RULES_FILE).load())


@app.get("/resultats")
def results_page():
    """Page Résultats : mesures de evaluate.py et de train_model.py."""
    return render_template("resultats.html", model=json.loads(MODEL_RESULTS.read_text("utf-8")),
                           evaluation=json.loads(IDS_RESULTS.read_text("utf-8")))


def list_captures():
    """Fichiers .pcap du dossier captures/."""
    return sorted(path.name for path in CAPTURES_DIR.glob("*.pcap"))


if __name__ == "__main__":
    threading.Timer(1, webbrowser.open, ["http://127.0.0.1:5000"]).start()
    app.run(port=5000)      # accessible seulement depuis cette machine
