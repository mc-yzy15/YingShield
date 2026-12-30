package localmodel

import (
	"reflect"
	"strings"
	"testing"
)

// testVocab is a tiny BERT-style vocab. Ids are line numbers:
// 0 [PAD] 1 [UNK] 2 [CLS] 3 [SEP] 4 [MASK] 5 hello 6 world
// 7 un 8 ##aff 9 ##able 10 unaffable? (no: greedy must pick un+##aff+##able)
// 10 get 11 / 12 api 13 users 14 ? 15 id 16 = 17 1 18 cafe 19 .
// 20 attack 21 ##ing 22 中 23 文 24 select 25 union
const testVocab = `[PAD]
[UNK]
[CLS]
[SEP]
[MASK]
hello
world
un
##aff
##able
get
/
api
users
?
id
=
1
cafe
.
attack
##ing
中
文
select
union
`

func mustTokenizer(t *testing.T) *Tokenizer {
	t.Helper()
	tok, err := ReadTokenizer(strings.NewReader(testVocab))
	if err != nil {
		t.Fatalf("ReadTokenizer: %v", err)
	}
	return tok
}

func TestTokenizeLowercaseAndPunctuation(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize("Hello, WORLD!")
	// "," and "!" are not in vocab -> [UNK] each, punctuation isolated.
	want := []string{"hello", "[UNK]", "world", "[UNK]"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizeWordPieceGreedy(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize("unaffable attacking")
	want := []string{"un", "##aff", "##able", "attack", "##ing"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizeUnknownWordIsSingleUNK(t *testing.T) {
	tok := mustTokenizer(t)
	// "hellozzz": hello matches but zzz has no continuation, so the
	// whole word collapses to one [UNK] (BERT semantics).
	got := tok.Tokenize("hellozzz hello")
	want := []string{"[UNK]", "hello"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizeAccentStripAndCJK(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize("Café 中文")
	want := []string{"cafe", "中", "文"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizePayloadShape(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize("GET /api/users?id=1")
	want := []string{"get", "/", "api", "/", "users", "?", "id", "=", "1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizeSpecialKeptIntact(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize("[CLS] hello [SEP]")
	want := []string{"[CLS]", "hello", "[SEP]"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestTokenizeOverlongWord(t *testing.T) {
	tok := mustTokenizer(t)
	got := tok.Tokenize(strings.Repeat("hello", 30)) // 150 chars > 100
	want := []string{"[UNK]"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
}

func TestEncodeWrapsAndTruncates(t *testing.T) {
	tok := mustTokenizer(t)
	enc := tok.Encode("hello world", 256)
	wantIDs := []int64{2, 5, 6, 3}
	if !reflect.DeepEqual(enc.IDs, wantIDs) {
		t.Fatalf("IDs = %v, want %v", enc.IDs, wantIDs)
	}
	if !reflect.DeepEqual(enc.AttentionMask, []int64{1, 1, 1, 1}) {
		t.Fatalf("AttentionMask = %v", enc.AttentionMask)
	}
	if !reflect.DeepEqual(enc.TokenTypeIDs, []int64{0, 0, 0, 0}) {
		t.Fatalf("TokenTypeIDs = %v", enc.TokenTypeIDs)
	}
	enc = tok.Encode("hello world hello world", 4)
	if len(enc.IDs) != 4 || enc.IDs[0] != 2 || enc.IDs[3] != 3 {
		t.Fatalf("truncated Encode = %v", enc.IDs)
	}
	enc = tok.Encode("hello", 1)
	if !reflect.DeepEqual(enc.IDs, []int64{2, 3}) {
		t.Fatalf("maxLen<2 Encode = %v, want [CLS] [SEP]", enc.IDs)
	}
}

func TestReadTokenizerMissingSpecials(t *testing.T) {
	_, err := ReadTokenizer(strings.NewReader("hello\nworld\n"))
	if err == nil || !strings.Contains(err.Error(), "[PAD]") {
		t.Fatalf("err = %v, want missing-specials error", err)
	}
}

func TestReadTokenizerCRLFAndDuplicates(t *testing.T) {
	vocab := "[PAD]\r\n[UNK]\r\n[CLS]\r\n[SEP]\r\nhello\r\nhello\r\n"
	tok, err := ReadTokenizer(strings.NewReader(vocab))
	if err != nil {
		t.Fatalf("ReadTokenizer: %v", err)
	}
	enc := tok.Encode("hello", 8)
	if !reflect.DeepEqual(enc.IDs, []int64{2, 4, 3}) {
		t.Fatalf("IDs = %v, want first duplicate id kept", enc.IDs)
	}
}
