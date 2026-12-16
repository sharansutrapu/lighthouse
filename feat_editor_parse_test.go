package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShellSplit(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{`a b  c`, []string{"a", "b", "c"}},
		{"a\tb\nc", []string{"a", "b", "c"}},
		{`a "b c" 'd e'`, []string{"a", "b c", "d e"}},
		{`"say \"hi\""`, []string{`say "hi"`}},
		{`'no $expansion \n here'`, []string{`no $expansion \n here`}},
		{`"keep \n backslash"`, []string{`keep \n backslash`}},
		{`a\ b`, []string{"a b"}},
		{"a \\\n b", []string{"a", "b"}},
		{"a \\\r\n b", []string{"a", "b"}},
		{`x=" y"z`, []string{"x= yz"}},
		{`''`, []string{""}},
		{`a # comment` + "\n" + `b`, []string{"a", "b"}},
		{`a#notacomment`, []string{"a#notacomment"}},
		{`"#quoted"`, []string{"#quoted"}},
		{`$(id) ` + "`id` ${HOME} ; && | > <", []string{"$(id)", "`id`", "${HOME}", ";", "&&", "|", ">", "<"}},
		{`trailing\`, []string{`trailing\`}},
		{"", nil},
		{"   \n\t ", nil},
	}
	for _, tc := range tests {
		got, err := shellSplit(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}

	for _, bad := range []string{`'open`, `"open`, `a 'b`, `"a \"`} {
		_, err := shellSplit(bad)
		assert.Error(t, err, bad)
	}
	_, err := shellSplit(strings.Repeat("a ", maxRunTokens+10))
	assert.Error(t, err, "a command with thousands of words is refused")
}

const fullRunCommand = `docker run -d -it --name web --restart unless-stopped \
  -p 8080:80 -p 127.0.0.1:8443:443/tcp -p 53:53/udp -p 9000 -p [::1]:7000:7000 \
  -v data:/data -v /srv/conf:/etc/conf:ro --mount type=bind,source=/a,target=/b,readonly \
  --tmpfs /tmp:rw,size=64m -e MODE=prod -e "GREETING=hello world" \
  --network backend --net-alias api --ip 172.20.0.5 -m 512m --memory-swap 1g --cpus 1.5 --cpu-shares 512 --pids-limit 100 \
  -l team=platform --label empty -u 1000:1000 -w /app --entrypoint /entry.sh -h myhost \
  --cap-add NET_ADMIN --cap-drop ALL --privileged --read-only --init \
  --health-cmd "curl -f http://localhost/" --health-interval 10s --health-timeout 3s --health-retries 3 --health-start-period 1m \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  --dns 1.1.1.1 --add-host db:10.0.0.2 --pid host --ipc private --security-opt no-new-privileges \
  --device /dev/fuse --ulimit nofile=1024:2048 --sysctl net.core.somaxconn=1024 \
  --stop-signal SIGINT --stop-timeout 30 --expose 8080 \
  nginx:1.25 -g "daemon off;"`

func TestParseDockerRun_FullCommand(t *testing.T) {
	spec, warnings, err := parseDockerRun(fullRunCommand)
	require.NoError(t, err)
	assert.Empty(t, warnings)

	assert.Equal(t, "nginx:1.25", spec.Image)
	assert.Equal(t, "web", spec.Name)
	assert.Equal(t, []string{"-g", "daemon off;"}, spec.Command, "everything after the image belongs to the command")
	assert.Equal(t, []string{"/entry.sh"}, spec.Entrypoint)
	assert.True(t, spec.Tty)
	assert.True(t, spec.StdinOpen)
	assert.Equal(t, "unless-stopped", spec.RestartPolicy)
	assert.Equal(t, []PortMapping{
		{ContainerPort: 53, Protocol: "udp", HostPort: 53},
		{ContainerPort: 80, Protocol: "tcp", HostPort: 8080},
		{ContainerPort: 443, Protocol: "tcp", HostPort: 8443, HostIP: "127.0.0.1"},
		{ContainerPort: 7000, Protocol: "tcp", HostPort: 7000, HostIP: "::1"},
		{ContainerPort: 9000, Protocol: "tcp"},
	}, spec.Ports)
	assert.Equal(t, []string{"8080/tcp"}, spec.Expose)
	assert.Equal(t, []MountSpec{
		{Type: "bind", Source: "/a", Target: "/b", ReadOnly: true},
		{Type: "volume", Source: "data", Target: "/data"},
		{Type: "bind", Source: "/srv/conf", Target: "/etc/conf", ReadOnly: true},
		{Type: "tmpfs", Target: "/tmp", Options: "rw,size=64m"},
	}, spec.Mounts)
	assert.Equal(t, []EnvVar{{Key: "MODE", Value: "prod"}, {Key: "GREETING", Value: "hello world"}}, spec.Env)
	assert.Equal(t, "backend", spec.NetworkMode)
	assert.Equal(t, []NetworkAttachment{{Name: "backend", Aliases: []string{"api"}, IPv4: "172.20.0.5"}}, spec.Networks)
	assert.EqualValues(t, 512<<20, spec.Memory)
	assert.EqualValues(t, 1<<30, spec.MemorySwap)
	assert.EqualValues(t, 1_500_000_000, spec.NanoCPUs)
	assert.EqualValues(t, 512, spec.CPUShares)
	assert.EqualValues(t, 100, spec.PidsLimit)
	assert.Equal(t, map[string]string{"team": "platform", "empty": ""}, spec.Labels)
	assert.Equal(t, "1000:1000", spec.User)
	assert.Equal(t, "/app", spec.WorkingDir)
	assert.Equal(t, "myhost", spec.Hostname)
	assert.Equal(t, []string{"NET_ADMIN"}, spec.CapAdd)
	assert.Equal(t, []string{"ALL"}, spec.CapDrop)
	assert.True(t, spec.Privileged)
	assert.True(t, spec.ReadOnlyRootfs)
	require.NotNil(t, spec.Init)
	assert.True(t, *spec.Init)
	assert.Equal(t, &HealthcheckSpec{Test: []string{"CMD-SHELL", "curl -f http://localhost/"}, Interval: "10s", Timeout: "3s", StartPeriod: "1m", Retries: 3}, spec.Healthcheck)
	assert.Equal(t, "json-file", spec.LogDriver)
	assert.Equal(t, map[string]string{"max-size": "10m", "max-file": "3"}, spec.LogOptions)
	assert.Equal(t, []string{"1.1.1.1"}, spec.DNS)
	assert.Equal(t, []string{"db:10.0.0.2"}, spec.ExtraHosts)
	assert.Equal(t, "host", spec.PidMode)
	assert.Equal(t, "private", spec.IpcMode)
	assert.Equal(t, []string{"no-new-privileges"}, spec.SecurityOpt)
	assert.Equal(t, []DeviceSpec{{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rwm"}}, spec.Devices)
	assert.Equal(t, []UlimitSpec{{Name: "nofile", Soft: 1024, Hard: 2048}}, spec.Ulimits)
	assert.Equal(t, map[string]string{"net.core.somaxconn": "1024"}, spec.Sysctls)
	assert.Equal(t, "SIGINT", spec.StopSignal)
	require.NotNil(t, spec.StopTimeout)
	assert.Equal(t, 30, *spec.StopTimeout)
	require.NoError(t, validateSpec(spec), "a parsed spec is always a valid spec")
}

func TestParseDockerRun_Forms(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(t *testing.T, s ContainerSpec)
	}{
		{"attached and equals forms", `docker run -p8080:80 --name=web -eFOO=bar --memory=1g -d alpine sh -c 'echo hi'`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, "web", s.Name)
			assert.Equal(t, []PortMapping{{ContainerPort: 80, Protocol: "tcp", HostPort: 8080}}, s.Ports)
			assert.Equal(t, []EnvVar{{Key: "FOO", Value: "bar"}}, s.Env)
			assert.EqualValues(t, 1<<30, s.Memory)
			assert.Equal(t, []string{"sh", "-c", "echo hi"}, s.Command)
		}},
		{"combined short flags", `docker run -dit -ePORT=1 nginx`, func(t *testing.T, s ContainerSpec) {
			assert.True(t, s.Tty)
			assert.True(t, s.StdinOpen)
			assert.Equal(t, []EnvVar{{Key: "PORT", Value: "1"}}, s.Env)
		}},
		{"prompt and sudo prefixes", `$ sudo docker run nginx`, func(t *testing.T, s ContainerSpec) { assert.Equal(t, "nginx", s.Image) }},
		{"docker container run", `docker container run nginx`, func(t *testing.T, s ContainerSpec) { assert.Equal(t, "nginx", s.Image) }},
		{"line continuation and trailing comment", "docker run \\\n  -d \\\n  --name web \\\n  nginx # the web server", func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, "web", s.Name)
			assert.Equal(t, "nginx", s.Image)
			assert.Empty(t, s.Command)
		}},
		{"flags after the image are the command's", `docker run alpine ls -la --name nope`, func(t *testing.T, s ContainerSpec) {
			assert.Empty(t, s.Name)
			assert.Equal(t, []string{"ls", "-la", "--name", "nope"}, s.Command)
		}},
		{"end of options marker", `docker run -- alpine -x`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, "alpine", s.Image)
			assert.Equal(t, []string{"-x"}, s.Command)
		}},
		{"quoting", `docker run -e "A=say \"hi\"" -e 'B=$HOME' -e C=a\ b alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, map[string]string{"A": `say "hi"`, "B": "$HOME", "C": "a b"}, envMap(s.Env))
		}},
		{"anonymous volume", `docker run -v /data alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []MountSpec{{Type: "volume", Target: "/data"}}, s.Mounts)
		}},
		{"mount of a tmpfs", `docker run --mount type=tmpfs,target=/t,tmpfs-size=1m,tmpfs-mode=1777 alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []MountSpec{{Type: "tmpfs", Target: "/t", Options: "size=1048576,mode=1777"}}, s.Mounts)
		}},
		{"mount defaults to a volume", `docker run --mount src=v,dst=/v alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []MountSpec{{Type: "volume", Source: "v", Target: "/v"}}, s.Mounts)
		}},
		{"entrypoint reset", `docker run --entrypoint "" alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []string{""}, s.Entrypoint)
		}},
		{"entrypoint stays one word like the docker cli", `docker run --entrypoint "/bin/sh -c" alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []string{"/bin/sh -c"}, s.Entrypoint)
		}},
		{"restart with retries", `docker run --restart on-failure:5 alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, "on-failure", s.RestartPolicy)
			assert.Equal(t, 5, s.RestartMaxRetries)
		}},
		{"boolean flag with a value", `docker run --privileged=false --read-only=true alpine`, func(t *testing.T, s ContainerSpec) {
			assert.False(t, s.Privileged)
			assert.True(t, s.ReadOnlyRootfs)
		}},
		{"no healthcheck", `docker run --no-healthcheck alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, &HealthcheckSpec{Test: []string{"NONE"}}, s.Healthcheck)
		}},
		{"health options tune the image's own healthcheck", `docker run --health-interval 5s alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, &HealthcheckSpec{Test: []string{}, Interval: "5s"}, s.Healthcheck)
		}},
		{"ulimit with a single value", `docker run --ulimit nproc=64 alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []UlimitSpec{{Name: "nproc", Soft: 64, Hard: 64}}, s.Ulimits)
		}},
		{"device with permissions", `docker run --device /dev/a:rw alpine`, func(t *testing.T, s ContainerSpec) {
			assert.Equal(t, []DeviceSpec{{HostPath: "/dev/a", ContainerPath: "/dev/a", Permissions: "rw"}}, s.Devices)
		}},
		{"image with a registry port and digest", `docker run registry.example.com:5000/team/app@sha256:` + strings.Repeat("a", 64), func(t *testing.T, s ContainerSpec) {
			assert.True(t, strings.HasPrefix(s.Image, "registry.example.com:5000/team/app@sha256:"))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, _, err := parseDockerRun(tc.input)
			require.NoError(t, err)
			tc.check(t, spec)
		})
	}
}

func TestParseSizeBytes(t *testing.T) {
	for in, want := range map[string]int64{"100": 100, "512m": 512 << 20, "512M": 512 << 20, "1g": 1 << 30, "1GB": 1 << 30, "1.5g": 3 << 29, "64k": 64 << 10, "2mb": 2 << 20} {
		got, err := parseSizeBytes(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "lots", "-1m", "1x", "1.5.5g", "99999999999t"} {
		_, err := parseSizeBytes(bad)
		assert.Error(t, err, bad)
	}
}

func TestParseDockerRun_ShellSyntaxStaysLiteral(t *testing.T) {
	spec, warnings, err := parseDockerRun("docker run -e 'A=$(touch /tmp/pwned)' -e \"B=`id`\" -e C=${HOME} nginx echo hi && rm -rf / | tee out")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"A": "$(touch /tmp/pwned)", "B": "`id`", "C": "${HOME}"}, envMap(spec.Env))
	assert.Equal(t, []string{"echo", "hi", "&&", "rm", "-rf", "/", "|", "tee", "out"}, spec.Command, "operators are ordinary words here and nothing is executed")
	require.Len(t, warnings, 2)
	assert.Contains(t, warnings[0], "not evaluated")
	assert.Contains(t, warnings[1], "not interpreted")

	_, _, err = parseDockerRun("docker run nginx; rm -rf /")
	require.Error(t, err, "'nginx;' is not an image: the rest of the line is never reached")
	assert.Contains(t, err.Error(), "not a valid image")
}

func TestParseDockerRun_RejectsBadInput(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		message string
	}{
		{"empty", ``, "must start with 'docker run'"},
		{"not docker", `ls -la`, "must start with 'docker run'"},
		{"another docker command", `docker ps -a`, "only 'docker run'"},
		{"no image", `docker run -d`, "no image"},
		{"missing value at the end", `docker run --name`, "needs a value"},
		{"short flag without its value", `docker run -p`, "needs a value"},
		{"unterminated single quote", `docker run -e 'A=b nginx`, "unterminated single quote"},
		{"unterminated double quote", `docker run -e "A=b nginx`, "unterminated double quote"},
		{"unknown long flag", `docker run --gpus all nginx`, "unknown flag --gpus"},
		{"unknown short flag", `docker run -x nginx`, "unknown flag -x"},
		{"unknown flag in a cluster", `docker run -dz nginx`, "unknown flag -z"},
		{"rm is explained", `docker run --rm nginx`, "--rm"},
		{"env-file is refused", `docker run --env-file prod.env nginx`, "--env-file"},
		{"env without a value", `docker run -e SECRET nginx`, "SECRET"},
		{"port range", `docker run -p 8000-8010:8000-8010 nginx`, "ranges"},
		{"bad container port", `docker run -p 8080:99999 nginx`, "container port"},
		{"bad host port", `docker run -p http:80 nginx`, "host port"},
		{"too many colons in a port", `docker run -p 1:2:3:4 nginx`, "not a valid port mapping"},
		{"relative bind source", `docker run -v ./data:/data nginx`, "relative"},
		{"relative volume target", `docker run -v data nginx`, "absolute"},
		{"mount with an unknown key", `docker run --mount type=volume,source=v,target=/v,volume-opt=x=y nginx`, "volume-opt"},
		{"advanced network syntax", `docker run --network name=a,alias=b nginx`, "advanced"},
		{"alias without a user-defined network", `docker run --net-alias x nginx`, "user-defined network"},
		{"static ip without a network", `docker run --ip 10.0.0.1 nginx`, "user-defined network"},
		{"bad memory", `docker run -m lots nginx`, "--memory"},
		{"bad cpus", `docker run --cpus many nginx`, "--cpus"},
		{"bad health duration", `docker run --health-cmd x --health-interval soon nginx`, "health-interval"},
		{"bad boolean", `docker run --privileged=maybe nginx`, "true or false"},
		{"bad ulimit", `docker run --ulimit nofile nginx`, "--ulimit"},
		{"bad restart policy", `docker run --restart sometimes nginx`, "restart_policy"},
		{"bad image", `docker run NGINX`, "not a valid image"},
		{"image that is a shell pipeline", `docker run nginx|cat`, "not a valid image"},
		{"nul byte", "docker run nginx\x00", "NUL"},
		{"a lone dash", `docker run -`, "not a valid image"},
		{"invalid port protocol", `docker run -p 80:80/icmp nginx`, "protocol"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseDockerRun(tc.input)
			require.Error(t, err)
			var pe *runParseError
			assert.ErrorAs(t, err, &pe, "errors are meant for the person who pasted the command")
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}

func TestParseDockerRun_HugeInputIsRefusedUpFront(t *testing.T) {
	_, _, err := parseDockerRun("docker run -e A=" + strings.Repeat("x", maxRunCommandBytes) + " nginx")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too long")

	_, _, err = parseDockerRun("docker run " + strings.Repeat("-d ", 1200) + "nginx")
	require.Error(t, err, "words are capped as well as bytes")
	assert.Contains(t, err.Error(), "too many words")

	var b strings.Builder
	b.WriteString("docker run")
	for i := 0; i < 700; i++ {
		b.WriteString(" -e K" + strings.Repeat("a", i%5) + "=v")
	}
	b.WriteString(" nginx")
	_, _, err = parseDockerRun(b.String())
	require.Error(t, err, "more variables than a spec may hold are refused with a clear message")
}
