package main

// v6 held-out Go fixture (created BEFORE v6 rule edits):
// Header/Cookie SSRF & open redirect, weak password hash md5.Sum, ignored error & unchecked Write.
import (
	"crypto/md5"
	"net/http"
)

func hashUserPassword(password string) [16]byte {
	return md5.Sum([]byte(password))
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get("X-Target-Url")
	resp, _ := http.Get(target)
	w.Write([]byte(resp.Status))
}

func redirectHandler(w http.ResponseWriter, r *http.Request) {
	dest := r.FormValue("return_to")
	http.Redirect(w, r, dest, http.StatusFound)
}
