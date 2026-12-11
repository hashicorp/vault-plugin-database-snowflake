// Copyright IBM Corp. 2020, 2025
// SPDX-License-Identifier: MPL-2.0

package snowflake

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/snowflakedb/gosnowflake/v2"
	"github.com/stretchr/testify/require"
)

func generateTestPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}))
}

func TestOpenSnowflake(t *testing.T) {
	db, err := openSnowflake("account.snowflakecomputing.com/db", "user", []byte(generateTestPrivateKeyPEM(t)))
	if err != nil {
		t.Fatalf("Failed to open Snowflake connection: %v", err)
	}

	require.NotNil(t, db.Stats())
}

func TestGetSnowflakeConfig(t *testing.T) {
	testPrivateKey := generateTestPrivateKeyPEM(t)
	tt := map[string]struct {
		providedPrivateKey string
		username           string
		connectionURL      string
		expectedConfig     *gosnowflake.Config
		expectedError      string
	}{
		// confirms that the connection URL format upon initial release is correctly parsed
		"key pair connection URL format without params": {
			providedPrivateKey: testPrivateKey,
			username:           "testvaultuser",
			connectionURL:      "testaccount.snowflakecomputing.com/testdb",
			expectedConfig: &gosnowflake.Config{
				Account:  "testaccount",
				User:     "testvaultuser",
				Database: "testdb",
				PrivateKey: func() *rsa.PrivateKey {
					key, _ := getPrivateKey([]byte(testPrivateKey))
					return key
				}(),
				Authenticator: gosnowflake.AuthTypeJwt,
			},
		},
		// confirms that query params in the connection URL are correctly parsed
		"key pair connection URL format with query params": {
			providedPrivateKey: testPrivateKey,
			username:           "testvaultuser",
			connectionURL:      "testaccount.snowflakecomputing.com/testdb?disableOCSPChecks=true&maxRetryCount=5",
			expectedConfig: &gosnowflake.Config{
				Account:  "testaccount",
				User:     "testvaultuser",
				Database: "testdb",
				PrivateKey: func() *rsa.PrivateKey {
					key, _ := getPrivateKey([]byte(testPrivateKey))
					return key
				}(),
				DisableOCSPChecks: true,
				MaxRetryCount:     5,
				Authenticator:     gosnowflake.AuthTypeJwt,
			},
		},
		// confirms that DB is optional in the connection URL
		"key pair connection URL without DB": {
			providedPrivateKey: testPrivateKey,
			username:           "testvaultuser",
			connectionURL:      "testaccount.snowflakecomputing.com?disableOCSPChecks=true&maxRetryCount=5",
			expectedConfig: &gosnowflake.Config{
				Account: "testaccount",
				User:    "testvaultuser",
				PrivateKey: func() *rsa.PrivateKey {
					key, _ := getPrivateKey([]byte(testPrivateKey))
					return key
				}(),
				DisableOCSPChecks: true,
				MaxRetryCount:     5,
				Authenticator:     gosnowflake.AuthTypeJwt,
			},
		},
	}

	for name, tc := range tt {
		t.Run(name, func(t *testing.T) {
			cfg, err := getSnowflakeConfig(tc.connectionURL, tc.username, []byte(tc.providedPrivateKey))
			if tc.expectedError != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.expectedError)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cfg)
			// Compare all relevant fields for this test
			// this confirms that the config was correctly parsed from the provided inputs
			require.Equal(t, tc.expectedConfig.Account, cfg.Account)
			require.Equal(t, tc.expectedConfig.User, cfg.User)
			require.Equal(t, tc.expectedConfig.Database, cfg.Database)
			require.Equal(t, tc.expectedConfig.Authenticator, cfg.Authenticator)
			require.Equal(t, tc.expectedConfig.DisableOCSPChecks, cfg.DisableOCSPChecks)
			require.Equal(t, tc.expectedConfig.ServerSessionKeepAlive, cfg.ServerSessionKeepAlive)
			require.NotNil(t, cfg.PrivateKey)
		})
	}
}

// TestGetPrivateKey ensures reading private
// keys works as expected for multiple cases
func TestGetPrivateKey(t *testing.T) {
	testPrivateKey := generateTestPrivateKeyPEM(t)
	lines := strings.Split(strings.TrimSpace(testPrivateKey), "\n")
	testSingleLinePrivateKey := strings.Join([]string{lines[0], strings.Join(lines[1:len(lines)-1], ""), lines[len(lines)-1]}, "\n")
	tests := map[string]struct {
		providedPrivateKey string
		wantErr            error
	}{
		"valid private key string": {
			providedPrivateKey: testPrivateKey,
			wantErr:            nil,
		},
		"valid private key single-line string": {
			providedPrivateKey: testSingleLinePrivateKey,
			wantErr:            nil,
		},
		"empty private key": {
			providedPrivateKey: "",
			wantErr:            ErrInvalidPrivateKey,
		},
		"invalid private key": {
			providedPrivateKey: "-----BEGIN PRIVATE KEY-----\ninvalid\n",
			wantErr:            ErrInvalidPrivateKey,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := getPrivateKey([]byte(tt.providedPrivateKey))

			require.Equal(t, tt.wantErr, err)
		})
	}
}
