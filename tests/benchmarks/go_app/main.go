package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id))
	target := r.URL.Query().Get("url")
	http.Get(target)
	cmd := r.URL.Query().Get("cmd")
	exec.Command("sh", "-c", cmd)
	_ = &tls.Config{InsecureSkipVerify: true}
}
