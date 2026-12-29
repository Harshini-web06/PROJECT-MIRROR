
from urllib.parse import urlparse
import requests
import re


# 1. DIGITAL PROFILE LINK ANALYSIS

def analyze_profile_links(instagram, linkedin, github, other):
    links = {
        "Instagram": instagram,
        "LinkedIn": linkedin,
        "GitHub": github,
        "Other": other
    }

    results = []

    for platform, link in links.items():
        if not link or not link.strip():
            results.append({
                "platform": platform,
                "status": "Not provided",
                "risk": "Unknown",
                "message": "No profile link was submitted."
            })
            continue

        parsed = urlparse(link.strip())

        if parsed.scheme not in ["http", "https"] or not parsed.hostname:
            results.append({
                "platform": platform,
                "status": "Invalid URL",
                "risk": "Unknown",
                "message": "Please provide a valid web address."
            })
        else:
            results.append({
                "platform": platform,
                "status": "Link received",
                "risk": "Not assessed",
                "message": "Link format is valid. Profile contents have not been scanned."
            })

    return results


# 2. DIGITAL FOOTPRINT RISK SCORING

def calculate_risk_score(public_email, public_phone,
                         public_location, public_dob):
    score = 0
    findings = []

    if public_email:
        score += 20
        findings.append("Email address is publicly exposed.")

    if public_phone:
        score += 30
        findings.append("Phone number is publicly exposed.")

    if public_location:
        score += 25
        findings.append("Location information is publicly exposed.")

    if public_dob:
        score += 25
        findings.append("Date of birth is publicly exposed.")

    score = min(score, 100)

    if score <= 25:
        level = "Low"
    elif score <= 50:
        level = "Moderate"
    elif score <= 75:
        level = "High"
    else:
        level = "Very High"

    return {
        "score": score,
        "level": level,
        "findings": findings
    }


# 3. PRIVACY RECOMMENDATIONS

def generate_recommendations(public_email, public_phone,
                             public_location, public_dob):
    recommendations = []

    if public_email:
        recommendations.append({
            "title": "Protect Your Email",
            "message": "Avoid displaying your personal email publicly."
        })

    if public_phone:
        recommendations.append({
            "title": "Secure Your Phone Number",
            "message": "Remove your personal phone number from public profiles."
        })

    if public_location:
        recommendations.append({
            "title": "Limit Location Exposure",
            "message": "Avoid sharing your live location or home address publicly."
        })

    if public_dob:
        recommendations.append({
            "title": "Protect Your Date of Birth",
            "message": "Hide your full date of birth from public profiles."
        })

    if not recommendations:
        recommendations.append({
            "title": "Good Privacy Practice",
            "message": "Continue reviewing your public profile privacy settings."
        })

    return recommendations


# 4. GITHUB PUBLIC REPOSITORY SECURITY SCANNER

def scan_github_repository(repo_url):

    parsed = urlparse(repo_url.strip())

    if parsed.hostname not in ["github.com", "www.github.com"]:
        return {
            "status": "error",
            "message": "Please enter a valid public GitHub repository URL.",
            "findings": []
        }

    parts = [part for part in parsed.path.strip("/").split("/") if part]

    if len(parts) < 2:
        return {
            "status": "error",
            "message": "Enter a repository URL, not just a GitHub profile.",
            "findings": []
        }

    owner, repo = parts[0], parts[1].removesuffix(".git")

    if not re.fullmatch(r"[A-Za-z0-9-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        return {
            "status": "error",
            "message": "Invalid repository address.",
            "findings": []
        }

    api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1"

    try:
        response = requests.get(
            api_url,
            headers={"Accept": "application/vnd.github+json"},
            timeout=15
        )

        if response.status_code == 404:
            return {
                "status": "error",
                "message": "Repository not found or not publicly accessible.",
                "findings": []
            }

        response.raise_for_status()
        files = response.json().get("tree", [])

        patterns = {
            "Possible API key": r"(?i)(api[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}",
            "Possible access token": r"(?i)(access[_-]?token)\s*[:=]\s*['\"][^'\"]{8,}",
            "Possible password": r"(?i)(password)\s*[:=]\s*['\"][^'\"]{4,}",
            "Possible private key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        }

        findings = []
        skipped = 0

        for file in files:
            if file.get("type") != "blob":
                continue

            path = file.get("path", "")
            if file.get("size", 0) > 50000:
                skipped += 1
                continue

            if not path.lower().endswith((
                    ".py", ".js", ".ts", ".java", ".json",
                    ".env", ".txt", ".yml", ".yaml", ".php",
                    ".config", ".xml", ".sh"
            )):
                continue

            if len(findings) >= 50:
                break

            file_url = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"

            try:
                file_response = requests.get(file_url, timeout=10)
                if file_response.status_code != 200:
                    continue

                content = file_response.text[:50000]

                for line_number, line in enumerate(content.splitlines(), 1):
                    for finding_type, pattern in patterns.items():
                        if re.search(pattern, line):
                            findings.append({
                                "type": finding_type,
                                "file": path,
                                "line": line_number
                            })
                            break

                    if len(findings) >= 50:
                        break

            except requests.RequestException:
                continue

        return {
            "status": "success",
            "repository": f"{owner}/{repo}",
            "files_checked": len([
                f for f in files
                if f.get("type") == "blob"
                   and f.get("size", 0) <= 50000
                   and f.get("path", "").lower().endswith((
                    ".py", ".js", ".ts", ".java", ".json",
                    ".env", ".txt", ".yml", ".yaml", ".php",
                    ".config", ".xml", ".sh"
                ))
            ]),
            "findings": findings,
            "message": "Possible matches are indicators only, not confirmed exposed credentials."
        }

    except requests.RequestException:
        return {
            "status": "error",
            "message": "Could not access GitHub. Check your internet connection or try again.",
            "findings": []
        }
