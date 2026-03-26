package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "log"
    "net/http"
    "os"
    "path/filepath"
    "strings"
    "sync"
    "time"

    "github.com/nats-io/nats.go"
)

type EnrichedEvent struct {
    TS           string  `json:"ts"`
    SensorIP     string  `json:"sensor_ip"`
    SrcIP        string  `json:"src_ip"`
    DstIP        string  `json:"dst_ip"`
    SrcCountry   string  `json:"src_country"`
    SrcCity      string  `json:"src_city"`
    SrcASN       string  `json:"src_asn"`
    SrcOrg       string  `json:"src_org"`
    Protocol     string  `json:"protocol"`
    Payload      string  `json:"payload"`
    SignatureHit bool    `json:"signature_hit"`
    IOCHit       bool    `json:"ioc_hit"`
    AnomalyScore float64 `json:"anomaly_score"`
    Severity     string  `json:"severity"`
}

type Alert struct {
    AlertTS      string  `json:"alert_ts"`
    Title        string  `json:"title"`
    Severity     string  `json:"severity"`
    SensorIP     string  `json:"sensor_ip"`
    SrcIP        string  `json:"src_ip"`
    DstIP        string  `json:"dst_ip"`
    SrcCountry   string  `json:"src_country"`
    SrcCity      string  `json:"src_city"`
    SrcASN       string  `json:"src_asn"`
    SrcOrg       string  `json:"src_org"`
    Protocol     string  `json:"protocol"`
    AnomalyScore float64 `json:"anomaly_score"`
    SignatureHit bool    `json:"signature_hit"`
    IOCHit       bool    `json:"ioc_hit"`
}

var (
    alertsMu sync.RWMutex
    alerts   []Alert
)

func severityRank(level string) int {
    switch strings.ToLower(level) {
    case "critical":
        return 4
    case "high":
        return 3
    case "medium":
        return 2
    case "low":
        return 1
    default:
        return 1
    }
}

func severityThreshold() int {
    value := os.Getenv("ALERT_MIN_SEVERITY")
    if value == "" {
        value = "low"
    }
    return severityRank(value)
}

func main() {
    _ = os.MkdirAll("/data", 0o755)

    go processLoop()

    http.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
        w.WriteHeader(http.StatusOK)
        _, _ = w.Write([]byte("ok"))
    })

    http.HandleFunc("/alerts", func(w http.ResponseWriter, _ *http.Request) {
        alertsMu.RLock()
        defer alertsMu.RUnlock()
        w.Header().Set("Content-Type", "application/json")
        _ = json.NewEncoder(w).Encode(alerts)
    })

    log.Println("alerting-go en :8090")
    log.Fatal(http.ListenAndServe(":8090", nil))
}

func processLoop() {
    natsURL := os.Getenv("NATS_URL")
    if natsURL == "" {
        natsURL = "nats://nats:4222"
    }

    for {
        nc, err := nats.Connect(
            natsURL,
            nats.Name("alerting-go"),
            nats.MaxReconnects(-1),
            nats.ReconnectWait(2*time.Second),
        )
        if err != nil {
            log.Printf("nats connect error: %v", err)
            time.Sleep(2 * time.Second)
            continue
        }

        threshold := severityThreshold()

        sub, err := nc.SubscribeSync("ids.enriched")
        if err != nil {
            log.Printf("nats subscribe error: %v", err)
            nc.Close()
            time.Sleep(2 * time.Second)
            continue
        }

        for {
            msg, err := sub.NextMsg(2 * time.Second)
            if err != nil {
                if err == nats.ErrTimeout {
                    continue
                }
                log.Printf("nats read error: %v", err)
                break
            }

            var evt EnrichedEvent
            if err := json.Unmarshal(bytes.TrimSpace(msg.Data), &evt); err != nil {
                continue
            }

            if severityRank(evt.Severity) < threshold {
                continue
            }

            alert := Alert{
                AlertTS:      time.Now().UTC().Format(time.RFC3339),
                Title:        "Potential intrusion detected",
                Severity:     evt.Severity,
                SensorIP:     evt.SensorIP,
                SrcIP:        evt.SrcIP,
                DstIP:        evt.DstIP,
                SrcCountry:   evt.SrcCountry,
                SrcCity:      evt.SrcCity,
                SrcASN:       evt.SrcASN,
                SrcOrg:       evt.SrcOrg,
                Protocol:     evt.Protocol,
                AnomalyScore: evt.AnomalyScore,
                SignatureHit: evt.SignatureHit,
                IOCHit:       evt.IOCHit,
            }

            persistAlert(alert)
            indexAlert(alert)
        }

        nc.Close()
    }
}

func persistAlert(alert Alert) {
    alertsMu.Lock()
    alerts = append(alerts, alert)
    if len(alerts) > 200 {
        alerts = alerts[len(alerts)-200:]
    }
    alertsMu.Unlock()

    path := filepath.Clean("/data/alerts.ndjson")
    f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
    if err != nil {
        return
    }
    defer f.Close()

    b, _ := json.Marshal(alert)
    _, _ = f.Write(append(b, '\n'))
}

func indexAlert(alert Alert) {
    elasticURL := os.Getenv("ELASTIC_URL")
    if elasticURL == "" {
        return
    }

    body, _ := json.Marshal(alert)
    url := fmt.Sprintf("%s/ids-alerts/_doc", elasticURL)
    req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
    if err != nil {
        return
    }
    req.Header.Set("Content-Type", "application/json")

    client := &http.Client{Timeout: 2 * time.Second}
    resp, err := client.Do(req)
    if err != nil {
        return
    }
    defer resp.Body.Close()
}
