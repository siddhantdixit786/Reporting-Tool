"""Flask web application for generating VAPT reports.

Run:  python -m webapp.app   (from the repository root)
"""
from __future__ import annotations

import os
import re
import sys
import uuid

from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_file, url_for)
from werkzeug.utils import secure_filename

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from reporting_tool import config                                  # noqa: E402
from reporting_tool.content.resolver import ContentResolver        # noqa: E402
from reporting_tool.content.store import CacheStore                # noqa: E402
from reporting_tool.generator import build_report                  # noqa: E402
from reporting_tool.inputs.excel_loader import load_excel          # noqa: E402
from reporting_tool.inputs.poc_zip_loader import load_poc_zip      # noqa: E402
from reporting_tool.models import ProjectMetadata                  # noqa: E402

UPLOAD_DIR = os.path.join(ROOT, "webapp", "_uploads")
GENERATED_DIR = os.path.join(ROOT, "webapp", "_generated")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(GENERATED_DIR, exist_ok=True)

ALLOWED_EXCEL = {".xlsx", ".xlsm"}
ALLOWED_ZIP = {".zip"}
MAX_CONTENT_MB = 100

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "vapt-reporting-tool-dev-key")
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_MB * 1024 * 1024

# In-memory registry of generated reports for this process.
_REPORTS = {}


def _slug(text: str) -> str:
    text = re.sub(r"[^A-Za-z0-9]+", "_", text or "report").strip("_")
    return text or "report"


@app.route("/", methods=["GET"])
def index():
    return render_template(
        "index.html",
        report_types=config.REPORT_TYPES,
        type_labels=config.REPORT_TYPE_LABELS,
        severities=config.SEVERITY_ORDER,
    )


@app.route("/generate", methods=["POST"])
def generate():
    form = request.form
    report_type = form.get("report_type", "web")

    metadata = ProjectMetadata.from_dict({
        "report_type": report_type,
        "organization": form.get("organization", ""),
        "application_name": form.get("application_name", ""),
        "audit_type": form.get("audit_type", "Grey Box Testing"),
        "audit_target": form.get("audit_target", ""),
        "environment": form.get("environment", "Production"),
        "classification": form.get("classification", "Confidential"),
        "assessment_round": form.get("assessment_round", "First"),
        "audit_period": form.get("audit_period", ""),
        "analysts": form.get("analysts", ""),
        "app_description": form.get("app_description", ""),
        "login_details": form.get("login_details", ""),
    })

    mode = form.get("input_mode", "excel")
    allow_network = form.get("allow_network", "on") == "on"
    token = uuid.uuid4().hex
    work = os.path.join(UPLOAD_DIR, token)
    os.makedirs(work, exist_ok=True)

    resolver = ContentResolver(store=CacheStore(), allow_network=allow_network)

    try:
        if mode == "excel":
            f = request.files.get("excel_file")
            if not f or not f.filename:
                flash("Please upload an Excel file (.xlsx) with vulnerability name and severity.")
                return redirect(url_for("index"))
            ext = os.path.splitext(f.filename)[1].lower()
            if ext not in ALLOWED_EXCEL:
                flash(f"Unsupported file type '{ext}'. Please upload a .xlsx file.")
                return redirect(url_for("index"))
            xls_path = os.path.join(work, secure_filename(f.filename))
            f.save(xls_path)
            pairs = load_excel(xls_path)
            if not pairs:
                flash("No vulnerabilities found in the Excel file. Check the columns.")
                return redirect(url_for("index"))
            items = [(name, severity, []) for (name, severity) in pairs]
            summary = build_report(metadata, items,
                                   _out_path(token, metadata), resolver=resolver)
        else:
            f = request.files.get("poc_zip")
            if not f or not f.filename:
                flash("Please upload a POC zip (one folder per vulnerability with screenshots).")
                return redirect(url_for("index"))
            ext = os.path.splitext(f.filename)[1].lower()
            if ext not in ALLOWED_ZIP:
                flash(f"Unsupported file type '{ext}'. Please upload a .zip file.")
                return redirect(url_for("index"))
            zip_path = os.path.join(work, secure_filename(f.filename))
            f.save(zip_path)
            with load_poc_zip(zip_path) as bundle:
                if len(bundle) == 0:
                    flash("No screenshots found in the zip. Use one sub-folder per vulnerability.")
                    return redirect(url_for("index"))
                items = [(name, None, list(images)) for (name, images) in bundle.items()]
                summary = build_report(metadata, items,
                                       _out_path(token, metadata), resolver=resolver)
    except Exception as exc:  # pragma: no cover - surfaced to the user
        flash(f"Report generation failed: {exc}")
        return redirect(url_for("index"))

    _REPORTS[token] = summary
    return redirect(url_for("result", token=token))


def _out_path(token: str, metadata: ProjectMetadata) -> str:
    fname = f"{_slug(metadata.organization)}_{metadata.report_type}_VAPT_Report.docx"
    path = os.path.join(GENERATED_DIR, f"{token}__{fname}")
    return path


@app.route("/result/<token>")
def result(token):
    summary = _REPORTS.get(token)
    if not summary:
        abort(404)
    download_name = os.path.basename(summary["output_path"]).split("__", 1)[-1]
    return render_template(
        "result.html",
        token=token,
        summary=summary,
        download_name=download_name,
        type_labels=config.REPORT_TYPE_LABELS,
    )


@app.route("/download/<token>")
def download(token):
    summary = _REPORTS.get(token)
    if not summary or not os.path.exists(summary["output_path"]):
        abort(404)
    download_name = os.path.basename(summary["output_path"]).split("__", 1)[-1]
    return send_file(summary["output_path"], as_attachment=True,
                     download_name=download_name)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
