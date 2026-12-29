// Stand-in for Google + Code.gs, for a local test only.
package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"ok":true}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		resp, err := http.Post("http://127.0.0.1:9443/tunnel", "text/plain", bytes.NewReader(b))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})
	log.Fatal(http.ListenAndServeTLS("127.0.0.1:443", "c.pem", "k.pem", nil))
}
