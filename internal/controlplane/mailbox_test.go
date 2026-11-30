package controlplane

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestNodeMailboxLatestStateAndNotifyCollapse(t *testing.T) {
	mb := NewNodeMailbox()
	cfg1 := &model.NodeSpec{Protocol: "vmess", ServerPort: 10010}
	cfg2 := &model.NodeSpec{Protocol: "vless", ServerPort: 10020}

	mb.Apply(Event{Type: EventSyncConfig, Config: cfg1})
	mb.Apply(Event{Type: EventSyncConfig, Config: cfg2})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected collapsed notify signal")
	}

	mb.MarkReady()
	state := mb.DrainIfReady(nil)
	if !state.HasConfig || state.Config == nil {
		t.Fatal("expected config state")
	}
	if state.Config.Protocol != "vless" || state.Config.ServerPort != 10020 {
		t.Fatalf("unexpected config: %+v", state.Config)
	}
}

func TestNodeMailboxFullUsersOverwriteAndDeltaBeforeBaseline(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})
	mb.MarkReady()
	state := mb.DrainIfReady(nil)
	if !state.NeedsReconcile {
		t.Fatal("expected reconcile when delta arrives before baseline")
	}

	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "u1"}}})
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 2, UUID: "u2"}}})
	state = mb.DrainIfReady(nil)
	if !state.HasUsers {
		t.Fatal("expected users snapshot")
	}
	if len(state.Users) != 1 || state.Users[0].ID != 2 {
		t.Fatalf("unexpected users: %+v", state.Users)
	}
}

func TestNodeMailboxDevicesLatestWins(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{Type: EventSyncDevices, Devices: panel.DevicesResponse{
		Users: map[int][]string{1: {"192.0.2.1"}}, LocalOnly: map[int][]string{1: {"192.0.2.1"}},
	}})
	latest := panel.DevicesResponse{Users: map[int][]string{1: {"198.51.100.2"}}, LocalOnly: map[int][]string{}}
	mb.Apply(Event{Type: EventSyncDevices, Devices: latest})
	mb.Apply(Event{Type: EventSyncDevices, DeviceReview: true})
	mb.MarkReady()
	state := mb.DrainIfReady(nil)
	if !state.HasDevices {
		t.Fatal("expected devices state")
	}
	if !reflect.DeepEqual(state.Devices, latest) {
		t.Fatalf("unexpected device state: %v", state.Devices)
	}
	mb.Apply(Event{Type: EventSyncDevices, FetchDevices: true})
	mb.Apply(Event{Type: EventSyncDevices, DeviceReview: true})
	if next := mb.DrainIfReady(nil); !next.FetchDevices || next.HasDevices || !next.DeviceReview {
		t.Fatalf("incorrect REST fallback state: %+v", next)
	}
	mb.Apply(Event{Type: EventSyncDevices, FetchDevices: true})
	mb.Apply(Event{Type: EventSyncDevices, Devices: latest})
	if next := mb.DrainIfReady(nil); next.FetchDevices || !reflect.DeepEqual(next.Devices, latest) {
		t.Fatalf("new snapshot did not supersede REST fallback: %+v", next)
	}
}

func TestNodeMailboxReconcileNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()

	// Drain the MarkReady notification
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta without baseline should trigger reconcile AND notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on reconcile path")
	}

	state := mb.DrainIfReady(nil)
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile")
	}
}

func TestNodeMailboxDrainsDeltaAgainstCurrentUsers(t *testing.T) {
	mb := NewNodeMailbox()
	baseline := []model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}}
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta should now apply incrementally, not trigger reconcile
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 3, UUID: "u3"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify after delta")
	}

	state := mb.DrainIfReady(baseline)
	if state.NeedsReconcile {
		t.Fatal("should not need reconcile with a current baseline")
	}
	if !state.HasUsers {
		t.Fatal("expected users")
	}
	if len(state.Users) != 3 {
		t.Fatalf("expected 3 users, got %d: %+v", len(state.Users), state.Users)
	}
}

func TestNodeMailboxDeltaFailedApplyNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Invalid action should trigger reconcile and still notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "invalid_action",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on failed delta apply")
	}

	state := mb.DrainIfReady(nil)
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile for invalid delta action")
	}
}
func TestNodeMailboxCoalescesDeviceBansIndependentlyFromIPSnapshots(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{Type: EventSyncDevices, DeviceBans: map[int]int64{1: 200, 2: 150}})
	mb.Apply(Event{Type: EventSyncDevices, DeviceBans: map[int]int64{1: 100, 3: 300}})
	mb.Apply(Event{Type: EventSyncDevices, Devices: panel.DevicesResponse{Users: map[int][]string{1: {"192.0.2.1"}}}})
	mb.MarkReady()
	state := mb.DrainIfReady(nil)
	if !state.HasDevices || len(state.DeviceBans) != 3 || state.DeviceBans[1] != 200 ||
		state.DeviceBans[2] != 150 || state.DeviceBans[3] != 300 {
		t.Fatalf("incorrect coalesced device state: %+v", state)
	}
	if next := mb.DrainIfReady(nil); next.DeviceBans != nil {
		t.Fatal("drained bans were retained")
	}
}

func TestNodeMailboxInvalidConfigWithdrawsBufferedCandidate(t *testing.T) {
	mb := NewNodeMailbox()
	candidate := &model.NodeSpec{Protocol: "vless", ServerPort: 10020}
	mb.Apply(Event{Type: EventSyncConfig, Config: candidate})
	mb.Apply(Event{Type: EventSyncConfig, ConfigErr: errors.New("translate node config: unsupported")})

	mb.MarkReady()
	state := mb.DrainIfReady(nil)
	if state.HasConfig || state.Config != nil {
		t.Fatalf("withdrawn candidate was still delivered: %+v", state.Config)
	}
	if state.ConfigErr == nil {
		t.Fatal("invalid config was not reported")
	}

	// A later valid config clears the error.
	replacement := &model.NodeSpec{Protocol: "vless", ServerPort: 10030}
	mb.Apply(Event{Type: EventSyncConfig, Config: replacement})
	state = mb.DrainIfReady(nil)
	if state.ConfigErr != nil || !state.HasConfig || state.Config.ServerPort != 10030 {
		t.Fatalf("valid config after an invalid one was not delivered cleanly: %+v err=%v", state.Config, state.ConfigErr)
	}
}

func TestNodeMailboxDeltaKeepsRESTRevocation(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 1}, {ID: 2}}})
	if state := mb.DrainIfReady(nil); len(state.Users) != 2 {
		t.Fatal("did not receive initial WebSocket users")
	}

	// REST has removed user 2. An unrelated WS removal must use that list,
	// and removing its last user must deliver a nonnil empty snapshot.
	mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 1}}})
	state := mb.DrainIfReady([]model.UserSpec{{ID: 1}})
	if state.NeedsReconcile || !state.HasUsers || state.Users == nil || len(state.Users) != 0 {
		t.Fatalf("delta did not preserve the REST revocation: %+v", state)
	}
}

// The service compares configs by their JSON, so a copy that turns an empty
// list into none would rebuild the kernel without any change on the panel.
func TestNodeMailboxPassesTheConfigOnUnchanged(t *testing.T) {
	spec := func(change func(reflect.Value)) *model.NodeSpec {
		spec := &model.NodeSpec{Protocol: "vless", CertConfig: &config.CertConfig{}, Multiplex: &model.MultiplexConfig{Brutal: &model.BrutalConfig{}}}
		if change != nil {
			change(reflect.ValueOf(spec).Elem())
		}
		return spec
	}
	specs := map[string]*model.NodeSpec{"nothing set": {}, "nothing in the parts": spec(nil)}
	var add func(path string, at func(reflect.Value) reflect.Value, typ reflect.Type)
	add = func(path string, at func(reflect.Value) reflect.Value, typ reflect.Type) {
		for i := range typ.NumField() {
			field := typ.Field(i)
			name, value := path+field.Name, func(v reflect.Value) reflect.Value { return at(v).Field(i) }
			switch field.Type.Kind() {
			case reflect.Slice:
				specs[name+" empty"] = spec(func(v reflect.Value) { value(v).Set(reflect.MakeSlice(field.Type, 0, 0)) })
				specs[name+" set"] = spec(func(v reflect.Value) { value(v).Set(reflect.MakeSlice(field.Type, 2, 2)) })
			case reflect.Map:
				specs[name+" empty"] = spec(func(v reflect.Value) { value(v).Set(reflect.MakeMap(field.Type)) })
				specs[name+" set"] = spec(func(v reflect.Value) {
					entry := reflect.MakeMap(field.Type)
					entry.SetMapIndex(reflect.ValueOf("key"), reflect.Zero(field.Type.Elem()))
					value(v).Set(entry)
				})
			case reflect.Pointer:
				add(name+".", func(v reflect.Value) reflect.Value { return value(v).Elem() }, field.Type.Elem())
			}
		}
	}
	add("", func(v reflect.Value) reflect.Value { return v }, reflect.TypeFor[model.NodeSpec]())
	if _, ok := specs["CertConfig.DNSEnv empty"]; !ok || len(specs) < 12 {
		t.Fatalf("fields are missing: %v", slices.Sorted(maps.Keys(specs)))
	}
	for name, want := range specs {
		mailbox := NewNodeMailbox()
		mailbox.Apply(Event{Type: EventSyncConfig, Config: want})
		mailbox.MarkReady()
		state := mailbox.DrainIfReady(nil)
		before, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		after, err := json.Marshal(state.Config)
		if err != nil {
			t.Fatal(err)
		}
		if !state.HasConfig || string(before) != string(after) {
			t.Errorf("%s: %s became %s", name, before, after)
		}
	}
}

func TestNodeMailboxKeepsItsOwnCopyOfTheConfig(t *testing.T) {
	spec := &model.NodeSpec{
		Routes:           []model.RouteRule{{ID: 1}},
		CustomOutbounds:  []model.OutboundConfig{{Tag: "a"}},
		CustomRouteRules: make([]model.CustomRouteRule, 1),
	}
	want, _ := json.Marshal(spec)
	mailbox := NewNodeMailbox()
	mailbox.Apply(Event{Type: EventSyncConfig, Config: spec})
	spec.Routes[0].ID, spec.CustomOutbounds[0].Tag = 2, "b"
	spec.CustomRouteRules[0].Name = "b"
	mailbox.MarkReady()
	if got, _ := json.Marshal(mailbox.DrainIfReady(nil).Config); string(got) != string(want) {
		t.Fatalf("config = %s, want %s", got, want)
	}
}
