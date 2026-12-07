package runner

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeRequestHashBindsApplicationProtocol(t *testing.T) {
	request := ProbeRequest{Host: "service.example.test", Port: 6379, ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 3000}
	redisHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	request.ApplicationProtocol = "mqtt"
	mqttHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	if redisHash == mqttHash {
		t.Fatal("probe capability hash must bind the application protocol")
	}
	request.ApplicationProtocol = "arbitrary-protocol"
	if _, err := probeRequestHash(request); err == nil {
		t.Fatal("unsupported application protocol was accepted")
	}
}

func TestApplicationProbeRequestsHaveValidFraming(t *testing.T) {
	for _, protocol := range []string{"redis", "memcached", "postgresql", "kafka", "amqp", "mqtt", "ldap", "mssql", "dns", "mongodb"} {
		request, ok := applicationProbeRequest(protocol)
		if !ok || len(request) == 0 || len(request) > maxTCPProbeResponseBytes {
			t.Fatalf("protocol %q has no bounded probe request", protocol)
		}
		switch protocol {
		case "mssql":
			if int(binary.BigEndian.Uint16(request[2:4])) != len(request) {
				t.Fatalf("MSSQL prelogin length=%d request=%d", binary.BigEndian.Uint16(request[2:4]), len(request))
			}
		case "dns":
			if int(binary.BigEndian.Uint16(request[:2])) != len(request)-2 {
				t.Fatalf("DNS TCP frame length=%d request=%d", binary.BigEndian.Uint16(request[:2]), len(request)-2)
			}
		case "mongodb":
			if int(binary.LittleEndian.Uint32(request[:4])) != len(request) || binary.LittleEndian.Uint32(request[12:16]) != 2013 {
				t.Fatalf("MongoDB OP_MSG frame is invalid: length=%d opcode=%d", binary.LittleEndian.Uint32(request[:4]), binary.LittleEndian.Uint32(request[12:16]))
			}
			bson := request[21:]
			if int(binary.LittleEndian.Uint32(bson[:4])) != len(bson) {
				t.Fatalf("MongoDB BSON length=%d document=%d", binary.LittleEndian.Uint32(bson[:4]), len(bson))
			}
		}
	}
}

func TestProbeApplicationProtocolSendsRedisPingAndCapturesReply(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	want := []byte("*1\r\n$4\r\nPING\r\n")
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request := make([]byte, len(want))
		if _, err := io.ReadFull(server, request); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(request, want) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		if _, err := server.Write([]byte("+PONG\r\n")); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := probeApplicationProtocol(ctx, client, "fixture.invalid", "redis", time.Second)
	if response.IsError || string(response.Data) != "+PONG\r\n" {
		t.Fatalf("Redis probe response=%+v", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("Redis fixture failed: %v", err)
	}
}

func TestProbeApplicationProtocolDisconnectsMQTTCleanSession(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request := make([]byte, 25)
		if _, err := io.ReadFull(server, request); err != nil {
			serverDone <- err
			return
		}
		if request[0] != 0x10 || request[9] != 0x02 {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		if _, err := server.Write([]byte{0x20, 0x02, 0x00, 0x00}); err != nil {
			serverDone <- err
			return
		}
		disconnect := make([]byte, 2)
		if _, err := io.ReadFull(server, disconnect); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(disconnect, []byte{0xe0, 0x00}) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := probeApplicationProtocol(ctx, client, "fixture.invalid", "mqtt", time.Second)
	if response.IsError || !bytes.Equal(response.Data, []byte{0x20, 0x02, 0x00, 0x00}) {
		t.Fatalf("MQTT probe response=%+v", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("MQTT fixture failed: %v", err)
	}
}
