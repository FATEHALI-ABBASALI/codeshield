<?php
// v6 held-out PHP fixture (created BEFORE v6 rule edits):
// $_COOKIE unserialize, $_GET redirect, file inclusion, weak password hash, sanitized shell echo.

function restoreSession() {
    $raw = $_COOKIE["session_blob"];
    return unserialize($raw);
}

function bounceUser() {
    $dest = $_GET["next"];
    header("Location: " . $dest);
    exit;
}

function loadPage() {
    $page = $_GET["page"];
    include $page . ".php";
}

function hashUserPassword($password) {
    return md5($password);
}

function lookupHost() {
    $host = escapeshellarg($_GET["host"]);
    echo shell_exec("nslookup " . $host);
}

// Safe patterns (must NOT trigger)
function hashPasswordSafe($password) {
    return password_hash($password, PASSWORD_ARGON2ID);
}

function loadSafePage() {
    $page = basename($_GET["page"]);
    include "/var/pages/" . $page;
}
?>
