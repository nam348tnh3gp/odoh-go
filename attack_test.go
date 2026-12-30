package odoh

import (
	"bytes"
	"testing"
)

func TestAttackReplayResponseAcrossQueries(t *testing.T) {
	keyPair, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	type querySession struct {
		queryContext    QueryContext
		responseContext ResponseContext
	}

	newSession := func(dnsMessage []byte) querySession {
		t.Helper()

		encryptedQuery, queryContext, err := keyPair.Config.Contents.EncryptQuery(
			CreateObliviousDNSQuery(dnsMessage, 0),
		)
		if err != nil {
			t.Fatal(err)
		}

		_, responseContext, err := keyPair.DecryptQuery(encryptedQuery)
		if err != nil {
			t.Fatal(err)
		}
		return querySession{
			queryContext:    queryContext,
			responseContext: responseContext,
		}
	}

	first := newSession([]byte("query-one"))
	second := newSession([]byte("query-two"))

	answer := []byte("answer-for-query-one")
	replayedResponse, err := first.responseContext.EncryptResponse(
		CreateObliviousDNSResponse(answer, 0),
	)
	if err != nil {
		t.Fatal(err)
	}

	openedAnswer, err := first.queryContext.OpenAnswer(replayedResponse)
	if err != nil {
		t.Fatalf("response did not open in its original query context: %v", err)
	}
	if !bytes.Equal(openedAnswer, answer) {
		t.Fatalf("opened answer = %q, want %q", openedAnswer, answer)
	}

	if _, err := second.queryContext.OpenAnswer(replayedResponse); err == nil {
		t.Fatal("response from another query context was accepted")
	}
}
