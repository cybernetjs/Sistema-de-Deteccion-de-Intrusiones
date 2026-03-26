package main

import (
    "encoding/json"
    "io"
    "log"
    "net/http"
    "os"
    "time"
)

type Status struct {
    Service string `json:"service"`
    Time    string `json:"time"`
}

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("/health", healthHandler)
    mux.HandleFunc("/api/alerts", alertsHandler)

    log.Println("backend-go API en :8080")
    log.Fatal(http.ListenAndServe(":8080", withCORS(mux)))
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    _ = json.NewEncoder(w).Encode(Status{Service: "backend-go", Time: time.Now().UTC().Format(time.RFC3339)})
}

func alertsHandler(w http.ResponseWriter, _ *http.Request) {
    alertService := os.Getenv("ALERT_SERVICE_URL")
    if alertService == "" {
        alertService = "http://localhost:8090"
    }

    resp, err := http.Get(alertService + "/alerts")
    if err != nil {
        http.Error(w, "alert service unavailable", http.StatusBadGateway)
        return
    }
    defer resp.Body.Close()

    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(http.StatusOK)
    _, _ = io.Copy(w, resp.Body)
}

func withCORS(next http.Handler) http.Handler {
    allowedOrigin := os.Getenv("CORS_ALLOW_ORIGIN")
    if allowedOrigin == "" {
        allowedOrigin = "http://localhost:3000"
    }

    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
        w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
        w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

        if r.Method == http.MethodOptions {
            w.WriteHeader(http.StatusNoContent)
            return
        }
        next.ServeHTTP(w, r)
    })
}
