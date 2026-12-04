package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const testName = "_acme-challenge.abc12345.ip.example.com."

func newQuery(t *testing.T, name string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	return dnsmessage.Message{
		Header: dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
}

func unpack(t *testing.T, raw []byte) dnsmessage.Message {
	t.Helper()
	var reply dnsmessage.Message
	if err := reply.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	return reply
}

func txtValues(reply dnsmessage.Message) []string {
	var values []string
	for _, answer := range reply.Answers {
		values = append(values, answer.Body.(*dnsmessage.TXTResource).TXT...)
	}
	return values
}

func TestReplyCarriesEveryValue(t *testing.T) {
	txts = newTxtStore(time.Minute)
	txts.add(testName, "first")
	txts.add(testName, "second")

	raw, _, err := buildReply(newQuery(t, strings.ToUpper(testName), dnsmessage.TypeTXT))
	if err != nil {
		t.Fatal(err)
	}
	reply := unpack(t, raw)
	if got, want := txtValues(reply), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	header := reply.Header
	if !header.Response || !header.Authoritative || !header.RecursionDesired || header.Truncated || header.ID != 42 {
		t.Fatalf("unexpected header %+v", header)
	}
	question := newQuery(t, strings.ToUpper(testName), dnsmessage.TypeTXT).Questions[0]
	for _, answer := range reply.Answers {
		h := answer.Header
		if h.Name != question.Name || h.Type != dnsmessage.TypeTXT || h.Class != dnsmessage.ClassINET || h.TTL != 60 {
			t.Fatalf("unexpected answer header %+v", h)
		}
	}
}

func TestOtherQuestionsGetAnEmptyAuthoritativeAnswer(t *testing.T) {
	txts = newTxtStore(time.Minute)
	txts.add(testName, "first")

	for _, query := range []dnsmessage.Message{
		newQuery(t, testName, dnsmessage.TypeA),
		newQuery(t, testName, dnsmessage.TypeNS),
		newQuery(t, "_acme-challenge.unknown.ip.example.com.", dnsmessage.TypeTXT),
	} {
		raw, _, err := buildReply(query)
		if err != nil {
			t.Fatal(err)
		}
		reply := unpack(t, raw)
		if len(reply.Answers) != 0 || !reply.Header.Authoritative || reply.Header.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("%v %v: got %+v", query.Questions[0].Type, query.Questions[0].Name, reply)
		}
		if len(reply.Questions) != 1 || reply.Questions[0] != query.Questions[0] {
			t.Fatalf("question not echoed: %+v", reply.Questions)
		}
	}
}

func TestOversizedReplyKeepsTheNewestValuesAndIsTruncated(t *testing.T) {
	txts = newTxtStore(time.Minute)
	now := time.Unix(1000, 0)
	txts.now = func() time.Time { return now }
	for _, v := range []string{"a", "b", "c"} {
		txts.add(testName, strings.Repeat(v, 200))
		now = now.Add(time.Second)
	}

	raw, values, err := buildReply(newQuery(t, testName, dnsmessage.TypeTXT))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxUDPReply {
		t.Fatalf("reply is %d bytes", len(raw))
	}
	reply := unpack(t, raw)
	if !reply.Header.Truncated {
		t.Fatal("reply should be marked truncated")
	}
	if want := []string{strings.Repeat("b", 200), strings.Repeat("c", 200)}; !reflect.DeepEqual(values, want) ||
		!reflect.DeepEqual(txtValues(reply), want) {
		t.Fatalf("got %d values, want the two newest", len(values))
	}
}

func TestDNSServerAnswersOverUDP(t *testing.T) {
	txts = newTxtStore(time.Minute)
	txts.add(testName, "first")
	txts.add(testName, "second")

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go dnsServer(conn, &wg)
	defer func() {
		conn.Close()
		wg.Wait() // dnsServer returns once its socket is closed
	}()

	client, err := net.DialUDP("udp", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for qtype, want := range map[dnsmessage.Type][]string{
		dnsmessage.TypeTXT: {"first", "second"},
		dnsmessage.TypeA:   nil,
	} {
		query := newQuery(t, testName, qtype)
		raw, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(raw); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("%v: no reply: %v", qtype, err)
		}
		reply := unpack(t, buf[:n])
		if !reply.Header.Response {
			t.Fatalf("%v: reply is not marked as a response", qtype)
		}
		if got := txtValues(reply); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v: got %v, want %v", qtype, got, want)
		}
	}
}

func TestUpdateAddsValuesNextToExistingOnes(t *testing.T) {
	txts = newTxtStore(time.Minute)
	for _, body := range []string{
		`{"domain": "` + testName + `", "txt": "first"}`,
		`{"domain": "` + testName + `", "txt": "second"}`,
	} {
		recorder := httptest.NewRecorder()
		updateTxtHandler(recorder, httptest.NewRequest(http.MethodPost, "/update", strings.NewReader(body)))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status %d: %s", recorder.Code, recorder.Body)
		}
	}
	if got, want := txts.get(testName), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestUpdateRejectsValuesLongerThanATXTString(t *testing.T) {
	txts = newTxtStore(time.Minute)
	body := `{"domain": "` + testName + `", "txt": "` + strings.Repeat("x", maxTXTValue+1) + `"}`
	recorder := httptest.NewRecorder()
	updateTxtHandler(recorder, httptest.NewRequest(http.MethodPost, "/update", strings.NewReader(body)))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	if got := txts.get(testName); got != nil {
		t.Fatalf("stored %d values, want none", len(got))
	}
}
