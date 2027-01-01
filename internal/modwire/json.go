// Package modwire implements the shared strict JSON profile for signed module objects.
package modwire

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

var timeType = reflect.TypeFor[time.Time]()

func Decode(data []byte, target any) bool {
	if !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if !match(decoder, reflect.TypeOf(target).Elem(), 0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF && json.Unmarshal(data, target) == nil
}

func validUnicodeEscapes(data []byte) bool {
	for index := 0; index+1 < len(data); index++ {
		if data[index] != '\\' {
			continue
		}
		index++
		if data[index] != 'u' || index+4 >= len(data) {
			continue
		}
		first := hexUnit(data[index+1 : index+5])
		switch {
		case first >= 0xdc00 && first <= 0xdfff:
			return false
		case first >= 0xd800 && first <= 0xdbff:
			if index+10 >= len(data) || data[index+5] != '\\' || data[index+6] != 'u' {
				return false
			}
			second := hexUnit(data[index+7 : index+11])
			if second < 0xdc00 || second > 0xdfff {
				return false
			}
			index += 10
		default:
			index += 4
		}
	}
	return true
}

func hexUnit(data []byte) int {
	value := 0
	for _, char := range data {
		value <<= 4
		switch {
		case char >= '0' && char <= '9':
			value += int(char - '0')
		case char >= 'a' && char <= 'f':
			value += int(char-'a') + 10
		case char >= 'A' && char <= 'F':
			value += int(char-'A') + 10
		default:
			return -1
		}
	}
	return value
}

func match(decoder *json.Decoder, shape reflect.Type, depth int) bool {
	if depth > 16 {
		return false
	}
	if shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	if shape == timeType || shape.Kind() == reflect.String {
		text, ok := token.(string)
		return ok && (shape != timeType || strings.HasSuffix(text, "Z"))
	}
	switch shape.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return false
		}
		type member struct {
			shape    reflect.Type
			optional bool
		}
		fields := make(map[string]member, shape.NumField())
		for field := range shape.Fields() {
			name, option, _ := strings.Cut(field.Tag.Get("json"), ",")
			fields[name] = member{field.Type, option == "omitempty"}
		}
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			field, known := fields[name]
			if err != nil || !ok || !known || !match(decoder, field.shape, depth+1) {
				return false
			}
			delete(fields, name)
		}
		for _, field := range fields {
			if !field.optional {
				return false
			}
		}
		closing, err := decoder.Token()
		return err == nil && closing == json.Delim('}')
	case reflect.Slice:
		if token != json.Delim('[') {
			return false
		}
		for decoder.More() {
			if !match(decoder, shape.Elem(), depth+1) {
				return false
			}
		}
		closing, err := decoder.Token()
		return err == nil && closing == json.Delim(']')
	case reflect.Int, reflect.Int64, reflect.Uint64:
		number, ok := token.(json.Number)
		return ok && !strings.ContainsAny(string(number), ".eE") && number != "-0"
	default:
		return false
	}
}
