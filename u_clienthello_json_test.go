package tls

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestClientHelloSpecJSONUnmarshaler(t *testing.T) {
	testClientHelloSpecJSONUnmarshaler(t, "testdata/ClientHello-JSON-Chrome102.json", "Chrome102", testLegacyChrome102Spec())
	testClientHelloSpecJSONUnmarshaler(t, "testdata/ClientHello-JSON-Firefox105.json", "Firefox105", testLegacyFirefox105Spec())
	testClientHelloSpecJSONUnmarshaler(t, "testdata/ClientHello-JSON-iOS14.json", "iOS14", testLegacyIOS14Spec())
	testClientHelloSpecJSONUnmarshaler(t, "testdata/ClientHello-JSON-Edge106.json", "Edge106", testLegacyEdge106Spec())
}

func testClientHelloSpecJSONUnmarshaler(
	t *testing.T,
	jsonFilepath string,
	name string,
	truthSpec ClientHelloSpec,
) {
	jsonCH, err := os.ReadFile(jsonFilepath)
	if err != nil {
		t.Fatal(err)
	}

	var chsju ClientHelloSpecJSONUnmarshaler
	if err := json.Unmarshal(jsonCH, &chsju); err != nil {
		t.Fatal(err)
	}

	jsonSpec := chsju.ClientHelloSpec()

	// Compare CipherSuites
	if !reflect.DeepEqual(jsonSpec.CipherSuites, truthSpec.CipherSuites) {
		t.Errorf("JSONUnmarshaler %s: got %#v, want %#v", name, jsonSpec.CipherSuites, truthSpec.CipherSuites)
	}

	// Compare CompressionMethods
	if !reflect.DeepEqual(jsonSpec.CompressionMethods, truthSpec.CompressionMethods) {
		t.Errorf("JSONUnmarshaler %s: got %#v, want %#v", name, jsonSpec.CompressionMethods, truthSpec.CompressionMethods)
	}

	// Compare Extensions
	if len(jsonSpec.Extensions) != len(truthSpec.Extensions) {
		t.Errorf("JSONUnmarshaler %s: len(jsonExtensions) = %d != %d = len(truthExtensions)", name, len(jsonSpec.Extensions), len(truthSpec.Extensions))
	}

	for i := range jsonSpec.Extensions {
		if !reflect.DeepEqual(jsonSpec.Extensions[i], truthSpec.Extensions[i]) {
			if _, ok := jsonSpec.Extensions[i].(*UtlsPaddingExtension); ok {
				testedPaddingExt := jsonSpec.Extensions[i].(*UtlsPaddingExtension)
				savedPaddingExt := truthSpec.Extensions[i].(*UtlsPaddingExtension)
				if testedPaddingExt.PaddingLen != savedPaddingExt.PaddingLen || testedPaddingExt.WillPad != savedPaddingExt.WillPad {
					t.Errorf("got %#v, want %#v", testedPaddingExt, savedPaddingExt)
				} else {
					continue // UtlsPaddingExtension has non-nil function member
				}
			}
			t.Errorf("JSONUnmarshaler %s: got %#v, want %#v", name, jsonSpec.Extensions[i], truthSpec.Extensions[i])
		}
	}
}

func TestClientHelloSpecUnmarshalJSON(t *testing.T) {
	testClientHelloSpecUnmarshalJSON(t, "testdata/ClientHello-JSON-Chrome102.json", "Chrome102", testLegacyChrome102Spec())
	testClientHelloSpecUnmarshalJSON(t, "testdata/ClientHello-JSON-Firefox105.json", "Firefox105", testLegacyFirefox105Spec())
	testClientHelloSpecUnmarshalJSON(t, "testdata/ClientHello-JSON-iOS14.json", "iOS14", testLegacyIOS14Spec())
	testClientHelloSpecUnmarshalJSON(t, "testdata/ClientHello-JSON-Edge106.json", "Edge106", testLegacyEdge106Spec())
}

func testClientHelloSpecUnmarshalJSON(
	t *testing.T,
	jsonFilepath string,
	name string,
	truthSpec ClientHelloSpec,
) {
	var jsonSpec ClientHelloSpec
	jsonCH, err := os.ReadFile(jsonFilepath)
	if err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(jsonCH, &jsonSpec); err != nil {
		t.Fatal(err)
	}

	// Compare CipherSuites
	if !reflect.DeepEqual(jsonSpec.CipherSuites, truthSpec.CipherSuites) {
		t.Errorf("UnmarshalJSON %s: got %#v, want %#v", name, jsonSpec.CipherSuites, truthSpec.CipherSuites)
	}

	// Compare CompressionMethods
	if !reflect.DeepEqual(jsonSpec.CompressionMethods, truthSpec.CompressionMethods) {
		t.Errorf("UnmarshalJSON %s: got %#v, want %#v", name, jsonSpec.CompressionMethods, truthSpec.CompressionMethods)
	}

	// Compare Extensions
	if len(jsonSpec.Extensions) != len(truthSpec.Extensions) {
		t.Errorf("UnmarshalJSON %s: len(jsonExtensions) = %d != %d = len(truthExtensions)", jsonFilepath, len(jsonSpec.Extensions), len(truthSpec.Extensions))
	}

	for i := range jsonSpec.Extensions {
		if !reflect.DeepEqual(jsonSpec.Extensions[i], truthSpec.Extensions[i]) {
			if _, ok := jsonSpec.Extensions[i].(*UtlsPaddingExtension); ok {
				testedPaddingExt := jsonSpec.Extensions[i].(*UtlsPaddingExtension)
				savedPaddingExt := truthSpec.Extensions[i].(*UtlsPaddingExtension)
				if testedPaddingExt.PaddingLen != savedPaddingExt.PaddingLen || testedPaddingExt.WillPad != savedPaddingExt.WillPad {
					t.Errorf("got %#v, want %#v", testedPaddingExt, savedPaddingExt)
				} else {
					continue // UtlsPaddingExtension has non-nil function member
				}
			}
			t.Errorf("UnmarshalJSON %s: got %#v, want %#v", name, jsonSpec.Extensions[i], truthSpec.Extensions[i])
		}
	}
}
