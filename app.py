
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, send_file
)

from analyzer import (
    analyze_profile_links,
    calculate_risk_score,
    generate_recommendations,
    scan_github_repository
)

from pdf_report import generate_pdf_report

from database import (
    init_db,
    save_scan,
    get_scan_history,
    save_github_scan,
    get_github_scan_history
)


app = Flask(__name__)
app.secret_key = "mirror_local_demo_key_2026"

init_db()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    if request.method == "POST":
        session["student_name"] = request.form.get("full_name", "")
        return redirect(url_for("analyzer"))

    return render_template("profile.html")


@app.route("/analyzer", methods=["GET", "POST"])
def analyzer():

    if request.method == "POST":

        instagram = request.form.get("instagram", "")
        linkedin = request.form.get("linkedin", "")
        github = request.form.get("github", "")
        other = request.form.get("other", "")

        analysis_results = analyze_profile_links(
            instagram, linkedin, github, other
        )

        public_email = request.form.get("public_email") == "yes"
        public_phone = request.form.get("public_phone") == "yes"
        public_location = request.form.get("public_location") == "yes"
        public_dob = request.form.get("public_dob") == "yes"

        risk_result = calculate_risk_score(
            public_email,
            public_phone,
            public_location,
            public_dob
        )

        recommendations = generate_recommendations(
            public_email,
            public_phone,
            public_location,
            public_dob
        )

        save_scan(risk_result)
        scan_history = get_scan_history()

        previous_score = None

        if len(scan_history) > 1:
            previous_score = scan_history[1]["risk_score"]

        score_difference = None

        if previous_score is not None:
            score_difference = risk_result["score"] - previous_score

        session["report_data"] = {
            "analysis_results": analysis_results,
            "risk_result": risk_result,
            "recommendations": recommendations
        }

        return render_template(
            "dashboard.html",
            instagram=instagram,
            linkedin=linkedin,
            github=github,
            other=other,
            analysis_results=analysis_results,
            risk_result=risk_result,
            recommendations=recommendations,
            scan_history=scan_history,
            previous_score=previous_score,
            score_difference=score_difference
        )

    return render_template("analyzer.html")


@app.route("/github-scanner", methods=["GET", "POST"])
def github_scanner():

    result = None

    if request.method == "POST":

        repo_url = request.form.get("repo_url", "").strip()

        if repo_url:
            result = scan_github_repository(repo_url)
        else:
            result = {
                "status": "error",
                "message": "Please enter a GitHub repository URL.",
                "findings": []
            }

        save_github_scan(result)

    github_history = get_github_scan_history()

    return render_template(
        "github_scanner.html",
        result=result,
        github_history=github_history
    )


@app.route("/download-report")
def download_report():

    report_data = session.get("report_data")

    if not report_data:
        return redirect(url_for("analyzer"))

    pdf_file = generate_pdf_report(
        report_data["risk_result"],
        report_data["analysis_results"],
        report_data["recommendations"]
    )

    return send_file(
        pdf_file,
        as_attachment=True,
        download_name="MIRROR_Security_Report.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    app.run(debug=True)
