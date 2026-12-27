#!/usr/bin/env python3
"""The dork library for LeakScope.

Dorks are grouped by what they look for, so a scan can run one category, a
few, or all of them. Every dork uses only the four operators the search layer
knows how to translate: site:, filetype:, inurl:, intitle:.

GITHUB_PATTERNS are the same idea for the GitHub code search API: a keyword
plus the target domain, looked for in code.
"""
from __future__ import annotations

CATEGORIES = {
    # Secrets that ship in config files.
    "env-config": [
        'site:{d} filetype:env "DB_PASSWORD"',
        'site:{d} filetype:env "APP_KEY"',
        'site:{d} filetype:env "MAIL_PASSWORD"',
        'site:{d} filetype:env "AWS_SECRET_ACCESS_KEY"',
        'site:{d} filetype:env "STRIPE_SECRET"',
        'site:{d} filetype:yml "password:"',
        'site:{d} filetype:yaml "secret:"',
        'site:{d} filetype:ini "password"',
        'site:{d} filetype:conf "db_password"',
        'site:{d} filetype:properties "spring.datasource.password"',
        'site:{d} filetype:json "api_key"',
        'site:{d} filetype:config "connectionString"',
    ],
    # Private keys and keystores.
    "keys-certs": [
        'site:{d} "BEGIN RSA PRIVATE KEY"',
        'site:{d} "BEGIN OPENSSH PRIVATE KEY"',
        'site:{d} "BEGIN EC PRIVATE KEY"',
        'site:{d} "BEGIN PGP PRIVATE KEY BLOCK"',
        'site:{d} "BEGIN PRIVATE KEY"',
        'site:{d} filetype:pem "PRIVATE KEY"',
        'site:{d} filetype:key "PRIVATE KEY"',
        'site:{d} filetype:p12',
        'site:{d} filetype:pfx',
        'site:{d} filetype:jks "keystore"',
        'site:{d} filetype:ppk "PuTTY-User-Key-File"',
        'site:{d} filetype:pem "BEGIN CERTIFICATE"',
    ],
    # Backups and database dumps.
    "backups-dumps": [
        'site:{d} filetype:sql "INSERT INTO"',
        'site:{d} filetype:sql "mysqldump"',
        'site:{d} filetype:sql "dump"',
        'site:{d} filetype:bak',
        'site:{d} filetype:backup',
        'site:{d} filetype:old "password"',
        'site:{d} filetype:zip "backup"',
        'site:{d} filetype:tar "backup"',
        'site:{d} filetype:gz "dump"',
        'site:{d} filetype:7z',
        'site:{d} filetype:sqlite',
        'site:{d} inurl:"db.sql"',
    ],
    # Version-control leftovers.
    "git-svn": [
        'site:{d} inurl:.git/config',
        'site:{d} inurl:.git/HEAD',
        'site:{d} inurl:.git/logs',
        'site:{d} inurl:.git/config "remote"',
        'site:{d} intitle:"index of" ".git"',
        'site:{d} inurl:.svn/entries',
        'site:{d} inurl:.svn/wc.db',
        'site:{d} inurl:"/.hg/"',
        'site:{d} inurl:.bzr',
        'site:{d} filetype:pack ".git"',
        'site:{d} inurl:.gitignore "password"',
        'site:{d} inurl:.git-credentials',
    ],
    # Admin surfaces that should not be reachable from the open internet.
    "admin-panels": [
        'site:{d} inurl:admin',
        'site:{d} inurl:administrator',
        'site:{d} inurl:phpmyadmin',
        'site:{d} inurl:wp-admin',
        'site:{d} inurl:"/manager/html"',
        'site:{d} inurl:console',
        'site:{d} intitle:"phpMyAdmin"',
        'site:{d} inurl:jenkins',
        'site:{d} inurl:grafana',
        'site:{d} intitle:"Kibana"',
        'site:{d} inurl:server-status',
        'site:{d} intitle:"Grafana"',
    ],
    # Directory listings, the classic accidental disclosure.
    "directory-listings": [
        'site:{d} intitle:"index of" "backup"',
        'site:{d} intitle:"index of" "config"',
        'site:{d} intitle:"index of" ".env"',
        'site:{d} intitle:"index of" "database"',
        'site:{d} intitle:"index of" "logs"',
        'site:{d} intitle:"index of" "uploads"',
        'site:{d} intitle:"index of" "parent directory"',
        'site:{d} intitle:"index of" "wp-config"',
        'site:{d} intitle:"index of" "docker"',
        'site:{d} intitle:"index of" "id_rsa"',
        'site:{d} intitle:"index of" "private"',
        'site:{d} intitle:"index of" "sql"',
    ],
    # Log files with credentials or tokens in them.
    "logs": [
        'site:{d} filetype:log "password"',
        'site:{d} filetype:log "Authorization: Bearer"',
        'site:{d} filetype:log "api_key"',
        'site:{d} filetype:log "DB_PASSWORD"',
        'site:{d} inurl:error.log',
        'site:{d} inurl:access.log',
        'site:{d} inurl:debug.log',
        'site:{d} inurl:"/logs/" "password"',
        'site:{d} filetype:txt "stack trace" "password"',
        'site:{d} filetype:log "Exception"',
        'site:{d} inurl:"laravel.log"',
        'site:{d} inurl:"debug.log"',
    ],
    # Cloud provider credentials.
    "cloud-credentials": [
        'site:{d} "AKIA"',
        'site:{d} "aws_access_key_id"',
        'site:{d} "aws_secret_access_key"',
        'site:{d} "AIza"',
        'site:{d} "service_account" "private_key"',
        'site:{d} "GOOGLE_APPLICATION_CREDENTIALS"',
        'site:{d} "DefaultEndpointsProtocol=https" "AccountKey"',
        'site:{d} "SharedAccessSignature"',
        'site:{d} filetype:json "client_secret"',
        'site:{d} "s3.amazonaws.com" "secret"',
        'site:{d} "storage.googleapis.com" "key"',
        'site:{d} "herokuapp" "api_key"',
    ],
    # CI, containers and cluster credentials.
    "ci-docker-k8s": [
        'site:{d} inurl:.gitlab-ci.yml "variables"',
        'site:{d} filetype:yml "CI_JOB_TOKEN"',
        'site:{d} filetype:yml "DOCKER_PASSWORD"',
        'site:{d} filetype:yml "NPM_TOKEN"',
        'site:{d} filetype:yml "SLACK_TOKEN"',
        'site:{d} inurl:.travis.yml "secure"',
        'site:{d} filetype:yml "kubeconfig"',
        'site:{d} "kind: Secret" "data:"',
        'site:{d} inurl:.github/workflows "secrets"',
        'site:{d} inurl:Dockerfile "ENV" "PASSWORD"',
        'site:{d} inurl:.dockerignore',
        'site:{d} filetype:yml "AZURE_CREDENTIALS"',
    ],
}

# Keywords for the GitHub code search API. Each one is searched as
# '<keyword> "<target>"'.
GITHUB_PATTERNS = [
    "DB_PASSWORD",
    "DATABASE_URL",
    "API_KEY",
    "api_key",
    "apikey",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AKIA",
    "aws_secret_access_key",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "AIza",
    "FIREBASE_API_KEY",
    "firebaseConfig",
    "GOOGLE_API_KEY",
    "GCP_SERVICE_ACCOUNT",
    "service_account",
    "private_key",
    "client_secret",
    "GOOGLE_CLIENT_SECRET",
    "STRIPE_SECRET",
    "sk_live_",
    "STRIPE_API_KEY",
    "SLACK_BOT_TOKEN",
    "xoxb-",
    "SLACK_WEBHOOK",
    "SENDGRID_API_KEY",
    "SG.",
    "TWILIO_AUTH_TOKEN",
    "TWILIO_ACCOUNT_SID",
    "MAILGUN_API_KEY",
    "MAIL_PASSWORD",
    "SMTP_PASSWORD",
    "JDBC",
    "jdbc:",
    "postgres://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "HEROKU_API_KEY",
    "NPM_TOKEN",
    "GITHUB_TOKEN",
    "gh_token",
    "AZURE_STORAGE_CONNECTION_STRING",
    "AccountKey",
    "JWT_SECRET",
    "SECRET_KEY_BASE",
    "ENCRYPTION_KEY",
    "SSH_PRIVATE_KEY",
    "PRIVATE_KEY",
    "CLOUDINARY_URL",
    "S3_BUCKET",
    "DATADOG_API_KEY",
    "OPENAI_API_KEY",
]

DEFAULT_CATEGORIES = tuple(CATEGORIES)


def selected_categories(names) -> list[str]:
    """Resolve a comma separated category list, or every category."""
    if not names or names == ["all"]:
        return list(CATEGORIES)
    resolved: list[str] = []
    for name in names:
        key = name.strip().lower()
        if key == "all":
            return list(CATEGORIES)
        if key not in CATEGORIES:
            raise ValueError(
                f"unknown dork category {name!r} (known: all, {', '.join(CATEGORIES)})"
            )
        if key not in resolved:
            resolved.append(key)
    return resolved


def dorks_for(categories) -> list[str]:
    """Every dork in the selected categories, in a stable order."""
    out: list[str] = []
    for category in categories:
        for dork in CATEGORIES[category]:
            if dork not in out:
                out.append(dork)
    return out
