package localmodel

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

// Special tokens every BERT vocab must define.
const (
	TokenPAD = "[PAD]"
	TokenUNK = "[UNK]"
	TokenCLS = "[CLS]"
	TokenSEP = "[SEP]"
)

// maxWordChars mirrors BERT's WordPiece cap: a basic token longer
// than this becomes a single [UNK] instead of being split.
const maxWordChars = 100

// Tokenizer is a BERT-uncased WordPiece tokenizer subset, written
// from the algorithm description (basic tokenization + greedy
// longest-match WordPiece) with no third-party code:
//
//   - lowercase, strip accents, drop control characters;
//   - isolate CJK characters and punctuation as their own tokens;
//   - greedy longest-match-first WordPiece with "##" continuations;
//   - a word that cannot be fully covered becomes one [UNK];
//   - Encode wraps with [CLS] ... [SEP] and truncates to maxLen.
//
// It is intentionally a subset: no sentence-pair encoding, no
// added-token trie beyond the four special tokens, no padding
// (callers pad to a batch shape if they ever batch; the one-core
// synchronous path runs batch=1).
type Tokenizer struct {
	vocab map[string]int64
	unkID int64
	clsID int64
	sepID int64
	padID int64
}

// Encoding is one tokenized sequence, batch=1.
type Encoding struct {
	IDs           []int64
	AttentionMask []int64
	TokenTypeIDs  []int64 // all zeros (single sequence)
	Tokens        []string
}

// LoadTokenizer reads a BERT vocab.txt (one token per line, id =
// zero-based line number) from path.
func LoadTokenizer(path string) (*Tokenizer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("localmodel: vocab file: %w", err)
	}
	defer f.Close()
	tok, err := ReadTokenizer(f)
	if err != nil {
		return nil, fmt.Errorf("localmodel: vocab %q: %w", path, err)
	}
	return tok, nil
}

// ReadTokenizer reads a BERT vocab from r. Interior empty lines are
// kept as empty tokens so ids never shift; a duplicate token keeps
// its first id. The four special tokens are required.
func ReadTokenizer(r io.Reader) (*Tokenizer, error) {
	vocab := make(map[string]int64)
	sc := bufio.NewScanner(r)
	// Vocab lines are short, but do not trust the file.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var id int64
	for sc.Scan() {
		token := strings.TrimSuffix(sc.Text(), "\r")
		if _, dup := vocab[token]; !dup {
			vocab[token] = id
		}
		id++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if id == 0 {
		return nil, fmt.Errorf("empty vocab")
	}
	t := &Tokenizer{vocab: vocab}
	var missing []string
	for _, sp := range []struct {
		name string
		dst  *int64
	}{
		{TokenPAD, &t.padID}, {TokenUNK, &t.unkID},
		{TokenCLS, &t.clsID}, {TokenSEP, &t.sepID},
	} {
		v, ok := vocab[sp.name]
		if !ok {
			missing = append(missing, sp.name)
			continue
		}
		*sp.dst = v
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("vocab missing special tokens %s", strings.Join(missing, " "))
	}
	return t, nil
}

// VocabSize returns the number of distinct tokens in the vocab.
func (t *Tokenizer) VocabSize() int { return len(t.vocab) }

// Encode tokenizes text into [CLS] pieces [SEP], truncating the
// pieces so the total length is at most maxLen (maxLen < 2 is
// treated as 2, yielding just [CLS] [SEP]).
func (t *Tokenizer) Encode(text string, maxLen int) Encoding {
	if maxLen < 2 {
		maxLen = 2
	}
	pieces := t.Tokenize(text)
	if len(pieces) > maxLen-2 {
		pieces = pieces[:maxLen-2]
	}
	enc := Encoding{
		IDs:           make([]int64, 0, len(pieces)+2),
		AttentionMask: make([]int64, 0, len(pieces)+2),
		TokenTypeIDs:  make([]int64, 0, len(pieces)+2),
		Tokens:        make([]string, 0, len(pieces)+2),
	}
	enc.append(TokenCLS, t.clsID)
	for _, p := range pieces {
		id, ok := t.vocab[p]
		if !ok {
			id = t.unkID
		}
		enc.append(p, id)
	}
	enc.append(TokenSEP, t.sepID)
	return enc
}

func (e *Encoding) append(token string, id int64) {
	e.Tokens = append(e.Tokens, token)
	e.IDs = append(e.IDs, id)
	e.AttentionMask = append(e.AttentionMask, 1)
	e.TokenTypeIDs = append(e.TokenTypeIDs, 0)
}

// Tokenize returns WordPiece tokens without [CLS]/[SEP].
func (t *Tokenizer) Tokenize(text string) []string {
	var out []string
	for _, basic := range basicTokenize(text) {
		out = append(out, t.wordPiece(basic)...)
	}
	return out
}

// wordPiece runs greedy longest-match-first on one basic token.
func (t *Tokenizer) wordPiece(word string) []string {
	if isSpecial(word) {
		if _, ok := t.vocab[word]; ok {
			return []string{word}
		}
		return []string{TokenUNK}
	}
	runes := []rune(word)
	if len(runes) > maxWordChars {
		return []string{TokenUNK}
	}
	var pieces []string
	start := 0
	for start < len(runes) {
		end := len(runes)
		var cur string
		for start < end {
			sub := string(runes[start:end])
			if start > 0 {
				sub = "##" + sub
			}
			if _, ok := t.vocab[sub]; ok {
				cur = sub
				break
			}
			end--
		}
		if cur == "" {
			// BERT semantics: one uncovered position makes the
			// whole word [UNK], discarding pieces found so far.
			return []string{TokenUNK}
		}
		pieces = append(pieces, cur)
		start = end
	}
	return pieces
}

func isSpecial(s string) bool {
	switch s {
	case TokenPAD, TokenUNK, TokenCLS, TokenSEP, "[MASK]":
		return true
	}
	return false
}

// basicTokenize is BERT's BasicTokenizer with do_lower_case=true:
// clean text, isolate CJK, lowercase + strip accents, then split on
// whitespace and punctuation. Special tokens appearing verbatim in
// the input are kept intact (lowercasing would destroy them, so
// they are recognised before case folding).
func basicTokenize(text string) []string {
	var tokens []string
	for _, field := range strings.FieldsFunc(cleanText(text), unicode.IsSpace) {
		if isSpecial(field) {
			tokens = append(tokens, field)
			continue
		}
		for _, tok := range splitPunctuation(isolateCJK(field)) {
			tokens = append(tokens, stripAccents(strings.ToLower(tok)))
		}
	}
	return tokens
}

// cleanText drops NUL/control/format characters (except tab/newline/
// carriage return, which act as whitespace) and normalizes all
// whitespace to plain spaces.
func cleanText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == 0 || r == 0xFFFD:
			// drop
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			// drop
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isolateCJK puts spaces around CJK characters, as BERT does, so
// each becomes its own basic token.
func isolateCJK(s string) string {
	var b strings.Builder
	for _, r := range s {
		if isCJK(r) {
			b.WriteByte(' ')
			b.WriteRune(r)
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0x20000 && r <= 0x2A6DF) ||
		(r >= 0x2A700 && r <= 0x2B73F) ||
		(r >= 0x2B740 && r <= 0x2B81F) ||
		(r >= 0x2B820 && r <= 0x2CEAF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x2F800 && r <= 0x2FA1F)
}

// splitPunctuation splits s so every punctuation character is its
// own token. BERT counts ASCII symbols $+<=>^`|~ as punctuation too,
// which matters here: payloads are full of them.
func splitPunctuation(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			flush()
		} else if isPunctuation(r) {
			flush()
			out = append(out, string(r))
		} else {
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

func isPunctuation(r rune) bool {
	if (r >= 33 && r <= 47) || (r >= 58 && r <= 64) ||
		(r >= 91 && r <= 96) || (r >= 123 && r <= 126) {
		return true
	}
	return unicode.IsPunct(r)
}

// stripAccents folds common Latin-1 / Latin Extended-A accented
// letters to their base letter and drops combining marks, mirroring
// BERT-uncased NFD accent stripping without an x/text dependency.
// Characters outside the table pass through unchanged (they will
// typically become [UNK] or match a multilingual vocab entry).
func stripAccents(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if base, ok := accentFold[r]; ok {
			b.WriteString(base)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

var accentFold = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a", 'æ': "ae",
	'ç': "c", 'ć': "c", 'č': "c",
	'ď': "d", 'đ': "d",
	'è': "e", 'é': "e", 'ê': "e", 'ë': "e", 'ē': "e", 'ė': "e", 'ę': "e", 'ě': "e",
	'ğ': "g",
	'ì': "i", 'í': "i", 'î': "i", 'ï': "i", 'ı': "i",
	'ł': "l",
	'ñ': "n", 'ń': "n", 'ň': "n",
	'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o", 'ő': "o", 'œ': "oe",
	'ŕ': "r", 'ř': "r",
	'ś': "s", 'ş': "s", 'š': "s", 'ß': "ss",
	'ť': "t",
	'ù': "u", 'ú': "u", 'û': "u", 'ü': "u", 'ű': "u", 'ů': "u",
	'ý': "y", 'ÿ': "y",
	'ź': "z", 'ż': "z", 'ž': "z",
}
