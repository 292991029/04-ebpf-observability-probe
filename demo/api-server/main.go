package main

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

// respRoundTrip executes minimal RESP commands without external Redis SDK overhead.
func respRoundTrip(addr string, args ...string) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return "", err
	}

	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func main() {
	addr := envOr("LISTEN_ADDR", ":8081")
	redisAddr := envOr("REDIS_ADDR", "127.0.0.1:6379")
	mysqlDSN := envOr("MYSQL_DSN", "demo:demo123@tcp(127.0.0.1:3306)/demo?parseTime=true")

	db, err := sql.Open("mysql", mysqlDSN)
	if err != nil {
		log.Fatalf("open mysql: %v", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	defer db.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/fast", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"slow":true}` + "\n"))
	})
	mux.HandleFunc("/users/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/users/")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"user_id":%q}`+"\n", id)
	})
	mux.HandleFunc("/redis-op", func(w http.ResponseWriter, _ *http.Request) {
		key := fmt.Sprintf("user:%d:profile", time.Now().Unix()%100)
		if _, err := respRoundTrip(redisAddr, "SET", key, "demo-secret-val"); err != nil {
			http.Error(w, "redis SET failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		reply, err := respRoundTrip(redisAddr, "GET", key)
		if err != nil {
			http.Error(w, "redis GET failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "redis key=%s reply=%s\n", key, reply)
	})
	mux.HandleFunc("/db-query", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		sleepSec := 0.0
		if raw := r.URL.Query().Get("sleep"); raw != "" {
			if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 && v <= 2 {
				sleepSec = v
			}
		}

		var count int
		if sleepSec > 0 {
			err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM orders WHERE SLEEP(?) = 0", sleepSec).Scan(&count)
		} else {
			err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM orders").Scan(&count)
		}
		if err != nil {
			http.Error(w, "mysql query failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "orders_count=%d sleep=%.3f\n", count, sleepSec)
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("demo api-server listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
