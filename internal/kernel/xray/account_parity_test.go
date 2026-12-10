package xray

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/xtls/xray-core/common/protocol"
	hysteriaAccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
)

// configUsers collects the users of every inbound in a parsed Xray config.
func configUsers(v reflect.Value, out *[]*protocol.User) {
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface:
		if !v.IsNil() {
			configUsers(v.Elem(), out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				configUsers(v.Field(i), out)
			}
		}
	case reflect.Slice:
		if users, ok := v.Interface().([]*protocol.User); ok {
			*out = append(*out, users...)
		}
	}
}

// credentials lists what a server checks a client against. Account.Equals is
// not enough: Shadowsocks compares only the key, so two ciphers with the same
// key size compare equal. VLESS Encryption and VMess Security are left out:
// the server reads neither (VMess takes the security from the request).
func credentials(account protocol.Account) string {
	switch a := account.(type) {
	case *shadowsocks.MemoryAccount:
		return fmt.Sprintf("shadowsocks cipher=%v key=%x", a.CipherType, a.Key)
	case *ss2022.MemoryAccount:
		return fmt.Sprintf("shadowsocks-2022 key=%x", a.Key)
	case *vless.MemoryAccount:
		return fmt.Sprintf("vless id=%s flow=%q", a.ID.String(), a.Flow)
	case *vmess.MemoryAccount:
		return fmt.Sprintf("vmess id=%s", a.ID.String())
	case *trojan.MemoryAccount:
		return fmt.Sprintf("trojan password=%q key=%x", a.Password, a.Key)
	case *hysteriaAccount.MemoryAccount:
		return fmt.Sprintf("hysteria auth=%q", a.Auth)
	}
	return fmt.Sprintf("unhandled %T", account)
}

// An account the node builds at runtime (added users, UUID replacements and
// rollback restores) must accept exactly the clients the account Xray built
// from the config accepts, for every spelling the panel can send.
func TestRuntimeAccountsMatchConfigAccounts(t *testing.T) {
	user := model.UserSpec{ID: 7, UUID: "11111111-1111-4111-8111-111111111111"}
	var cases []*panel.NodeConfig
	for _, cipher := range []string{
		"aes-128-gcm", "aead_aes_128_gcm", "AES-128-GCM",
		"aes-256-gcm", "aead_aes_256_gcm",
		"chacha20-ietf-poly1305", "chacha20-poly1305", "aead_chacha20_poly1305",
		"xchacha20-ietf-poly1305", "xchacha20-poly1305", "aead_xchacha20_poly1305",
		"2022-blake3-aes-128-gcm", "2022-BLAKE3-AES-128-GCM", "2022-blake3-aes-256-gcm",
		"none", "plain", "rc4-md5", "",
	} {
		cases = append(cases, &panel.NodeConfig{Protocol: "shadowsocks", Cipher: cipher, ServerPort: 18001,
			ServerKey: "MTIzNDU2Nzg5MDEyMzQ1Ng=="})
	}
	for _, flow := range []string{"", "xtls-rprx-vision"} {
		cases = append(cases, &panel.NodeConfig{Protocol: "vless", Flow: flow, ServerPort: 18002, Network: "tcp", TLS: 1})
	}
	cases = append(cases,
		&panel.NodeConfig{Protocol: "vmess", ServerPort: 18003},
		&panel.NodeConfig{Protocol: "trojan", ServerPort: 18004, TLS: 1},
		&panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 18005, TLS: 1})

	accepted := 0
	for _, nc := range cases {
		name := nc.Protocol + "/" + nc.Cipher + nc.Flow
		t.Run(name, func(t *testing.T) {
			spec := model.NodeSpecFromPanel(nc)
			runtime, runtimeErr := toMemoryUser(spec.Protocol, spec, user)
			pb, configErr := parseConfig(buildConfig(testKernelCfg, spec, []model.UserSpec{user}, kernel.TLSCert{}))
			if configErr != nil || runtimeErr != nil {
				if (configErr == nil) != (runtimeErr == nil) {
					t.Fatalf("config error %v, runtime error %v: one builder accepts what the other refuses", configErr, runtimeErr)
				}
				return
			}
			var users []*protocol.User
			for _, inbound := range pb.Inbound {
				if settings, err := inbound.ProxySettings.GetInstance(); err == nil {
					configUsers(reflect.ValueOf(settings), &users)
				}
			}
			var built []string
			for _, u := range users {
				if u.Email != userEmail(user.ID) {
					continue
				}
				account, err := u.ToMemoryUser()
				if err != nil {
					t.Fatal(err)
				}
				built = append(built, credentials(account.Account))
			}
			if len(built) != 1 {
				t.Fatalf("config has %d accounts for the user, want 1", len(built))
			}
			if got := credentials(runtime.Account); got != built[0] {
				t.Fatalf("runtime account %s, config account %s", got, built[0])
			}
			accepted++
		})
	}
	// Guard against a builder change that makes every case take the refusal
	// branch: the accepted spellings above must keep reaching the comparison.
	if accepted < 19 {
		t.Fatalf("only %d cases compared accounts, want 19", accepted)
	}
}
