package naive

import (
	"crypto/subtle"
	"errors"
	"github.com/metacubex/http/httputil"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/http"
)

func (l *Listener) authenticate(r *http.Request) (string, bool) {
	values := r.Header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return "", false
	}
	// BasicAuth reads Authorization. Keep proxy credentials separate from
	// the origin's Authorization header and authenticate each stream.
	auth := http.Request{Header: http.Header{"Authorization": values}}
	user, password, ok := auth.BasicAuth()
	if !ok {
		return "", false
	}
	expected, ok := l.config.Users[user]
	return user, ok && subtle.ConstantTimeCompare([]byte(password), []byte(expected)) == 1
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	err := l.naiveServe(w, r)
	if err == nil {
		return
	}
	if errors.Is(err, errAuthFailed) {
		s, _ := httputil.DumpRequest(r, false)
		log.Debugln("from %s, %s", r.RemoteAddr, string(s))
	}
	log.Debugln("from %s, %s", r.RemoteAddr, err.Error())
	l.fallbackHandler.httpServe(w, r)
}
func (l *Listener) naiveServe(w http.ResponseWriter, r *http.Request) error {
	rc := http.NewResponseController(w)
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		return errNotSuppordedProtoMajor
	}
	// NaiveProxy fetches the proxy home page before opening a tunnel.
	// These requests do not carry credentials or select a destination.
	if r.Method != http.MethodConnect {
		return errNotSuppordedMethod
	}
	user, ok := l.authenticate(r)
	if !ok {
		return errAuthFailed
	}
	if r.URL.Scheme != "" || r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil ||
		len(r.TransferEncoding) != 0 || r.ContentLength > 0 {
		return errNotSuppordedMethod
	}
	// HTTP/2 and HTTP/3 pass CONNECT's :authority through without URL parsing.
	target := socks5.ParseAddr(r.Host)
	if target == nil || target[0] == socks5.AtypDomainName && (target[1] == 0 || strings.ContainsAny(r.Host, "[] \t/\\?#@")) {
		return errNotSuppordedMethod
	}
	padded, ok := negotiatePadding(r.Header, w.Header())
	if !ok {
		return errNotSuppordedMethod
	}
	// Without HTTP/2, the client uses a synthetic CONNECT for its preamble.
	if r.ProtoMajor == 1 && r.Host == "preamble:0" {
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return nil
	}

	// Flush the CONNECT response before routing. A fast-open client can
	// already have sent the first bytes along with its request headers.
	var conn net.Conn
	if r.ProtoMajor == 1 {
		header := w.Header()
		raw, rw, err := rc.Hijack()
		if err != nil {
			return err
		}
		defer raw.Close()
		if !l.track(raw) {
			return nil
		}
		defer l.untrack(raw)
		// Write an unframed 200 and retain any buffered tunnel bytes.
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n")
		if err := header.Write(rw); err != nil {
			return err
		}
		_, _ = rw.WriteString("\r\n")
		if err := rw.Flush(); err != nil {
			return err
		}
		conn = N.WarpConnWithBioReader(raw, rw.Reader)
	} else {
		w.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			return err
		}
		stream := &streamConn{ReadCloser: r.Body, writer: w, controller: rc}
		httputils.SetAddrFromRequest(&stream.NetAddr, r)
		defer stream.closeWrapper()
		conn = stream
	}
	if padded {
		conn = &paddingConn{Conn: conn}
	}
	// Apply sniffing deadlines to the decoded tunnel. A native HTTP/2
	// read timeout permanently closes the request body.
	conn = N.NewDeadlineConn(conn)
	l.handler.HandleSocket(target, conn, inbound.WithInUser(user))
	return nil
}

func (l *Listener) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hijacked == nil {
		return false
	}
	l.hijacked[conn] = struct{}{}
	return true
}

func (l *Listener) untrack(conn net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hijacked, conn)
}

type fallbackHandler struct {
	reverseProxy *httputil.ReverseProxy
}

func (h *fallbackHandler) httpServe(w http.ResponseWriter, r *http.Request) {
	h.reverseProxy.ServeHTTP(w, r)
}

func NewFallbackHandler(rawURL string) (*fallbackHandler, error) {
	url, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	reverseProxy := httputil.NewSingleHostReverseProxy(url)
	reverseProxy.Director = func(req *http.Request) {
		req.URL.Scheme = url.Scheme
		req.URL.Host = url.Host
		req.Host = url.Host
	}
	reverseProxy.Transport = &http.Transport{
		DialContext:         dialer.NewDialer().DialContext,
		MaxIdleConns:        5000,
		MaxIdleConnsPerHost: 2000,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
	}
	return &fallbackHandler{
		reverseProxy: reverseProxy,
	}, nil
}

var (
	errAuthFailed                 = errors.New("auth failed")
	errNotSuppordedProtoMajor     = errors.New("not supporded protoMajor")
	errNotSuppordedMethod         = errors.New("not supported metthod")
	errNotHaveAuthorizationHeader = errors.New("notHaveAuthorizationHeader")
	errAuthTypeNotSupported       = errors.New("auth type is not supported")
	errMustPadding                = errors.New("must padding")
)
