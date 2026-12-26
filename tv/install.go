package tv

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// stream is one open service that both sides write to.
type stream struct {
	s          *sdbConn
	id, remote uint32
	in         []byte
	acks       int
	closed     bool
}

func (s *sdbConn) open(service string) (*stream, error) {
	s.nextID++
	t := &stream{s: s, id: s.nextID}
	s.c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writePacket(s.c, packet{cmdOPEN, t.id, 0, []byte(service + "\x00")}); err != nil {
		return nil, err
	}
	for t.acks == 0 && !t.closed {
		if err := t.pump(); err != nil {
			return nil, err
		}
	}
	if t.acks == 0 {
		return nil, fmt.Errorf("ТВ відхилив команду %q", service)
	}
	t.acks = 0
	return t, nil
}

// pump handles one packet from the TV.
func (t *stream) pump() error {
	p, err := readPacket(t.s.c)
	if err != nil {
		return err
	}
	if p.arg1 != t.id {
		return nil
	}
	switch p.cmd {
	case cmdOKAY:
		t.remote = p.arg0
		t.acks++
	case cmdWRTE:
		if len(t.in)+len(p.data) > maxReply {
			return errors.New("завелика відповідь")
		}
		t.in = append(t.in, p.data...)
		return writePacket(t.s.c, packet{cmdOKAY, t.id, p.arg0, nil})
	case cmdCLSE:
		if !t.closed {
			t.closed = true
			writePacket(t.s.c, packet{cmdCLSE, t.id, p.arg0, nil})
		}
	}
	return nil
}

func (t *stream) Write(b []byte) (int, error) {
	sent := 0
	for len(b) > 0 {
		n := min(len(b), t.s.max)
		t.s.c.SetDeadline(time.Now().Add(20 * time.Second))
		if err := writePacket(t.s.c, packet{cmdWRTE, t.id, t.remote, b[:n]}); err != nil {
			return sent, err
		}
		for want := t.acks + 1; t.acks < want; { // the TV confirms every block
			if t.closed {
				return sent, io.ErrClosedPipe
			}
			if err := t.pump(); err != nil {
				return sent, err
			}
		}
		sent += n
		b = b[n:]
	}
	return sent, nil
}

func (t *stream) read(n int) ([]byte, error) {
	for len(t.in) < n {
		if t.closed {
			return nil, io.ErrUnexpectedEOF
		}
		if err := t.pump(); err != nil {
			return nil, err
		}
	}
	b := t.in[:n]
	t.in = t.in[n:]
	return b, nil
}

func syncMsg(id string, n int, data []byte) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte(id), uint32(n)), data...)
}

// push copies a file to the TV, the way "sdb push" does.
func (s *sdbConn) push(r io.Reader, size int64, remote string, progress func(done int64)) error {
	t, err := s.open("sync:")
	if err != nil {
		return err
	}
	dest := remote + ",33188" // regular file, 0644
	if _, err := t.Write(syncMsg("SEND", len(dest), []byte(dest))); err != nil {
		return refusal(t, err)
	}
	buf := make([]byte, s.max-8) // header and data travel in one packet
	for done := int64(0); ; {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if _, err := t.Write(syncMsg("DATA", n, buf[:n])); err != nil {
				return refusal(t, err)
			}
			done += int64(n)
			progress(done)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			if done != size {
				return errors.New("файл змінився під час передачі")
			}
			break
		}
		if err != nil {
			return err
		}
	}
	if _, err := t.Write(syncMsg("DONE", int(time.Now().Unix()), nil)); err != nil {
		return refusal(t, err)
	}
	s.c.SetDeadline(time.Now().Add(60 * time.Second))
	h, err := t.read(8)
	if err != nil {
		return err
	}
	if string(h[:4]) != "OKAY" {
		return failText(t, h)
	}
	t.Write(syncMsg("QUIT", 0, nil))
	return nil
}

func failText(t *stream, h []byte) error {
	n := binary.LittleEndian.Uint32(h[4:])
	if string(h[:4]) != "FAIL" || n > 4096 {
		return errors.New("незрозуміла відповідь під час передачі")
	}
	m, _ := t.read(int(n))
	return fmt.Errorf("ТВ не прийняв файл: %s", m)
}

// refusal prefers the TV's own words when it stopped a transfer early.
func refusal(t *stream, err error) error {
	if len(t.in) >= 8 {
		h, _ := t.read(8)
		return failText(t, h)
	}
	return err
}

// follow reads a command that takes long, handing over its lines as they come.
func (t *stream) follow(idle time.Duration, line func(string)) (string, error) {
	var all strings.Builder
	flush := func(rest bool) {
		for {
			i := strings.IndexAny(string(t.in), "\r\n")
			if i < 0 && rest && len(t.in) > 0 {
				i = len(t.in) - 1
			}
			if i < 0 {
				return
			}
			l := strings.TrimSpace(string(t.in[:i+1]))
			t.in = t.in[i+1:]
			if l != "" {
				all.WriteString(l + "\n")
				line(l)
			}
		}
	}
	for !t.closed {
		t.s.c.SetDeadline(time.Now().Add(idle))
		if err := t.pump(); err != nil {
			flush(true)
			return all.String(), err
		}
		flush(false)
	}
	flush(true)
	return all.String(), nil
}

// connect retries, because old sets often drop the first connections.
func connect(t *TV) (c *sdbConn, err error) {
	for try := range 5 {
		if try > 0 {
			time.Sleep(time.Duration(try) * 400 * time.Millisecond)
		}
		if c, err = dialSDB(t.MyIP, net.JoinHostPort(t.IP, SDBPort), 3*time.Second); err == nil || errors.Is(err, ErrAuth) {
			return
		}
	}
	return
}

// ask runs a harmless question on its own connection, with retries.
func ask(t *TV, service string) (out string, err error) {
	for range 3 {
		var c *sdbConn
		if c, err = connect(t); err != nil {
			return "", err
		}
		out, err = c.run(service)
		c.c.Close()
		if err == nil {
			return
		}
	}
	return
}

var (
	idRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	dirRe     = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
	percentRe = regexp.MustCompile(`installing\[(\d{1,3})\]`)
	failRe    = regexp.MustCompile(`failed\[([^\]]*)\]`)
)

// listed says yes, no, or nothing when the TV does not tell.
func listed(out, pkg string) string {
	if !strings.Contains(out, "app_") {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		_, id, ok := strings.Cut(l, "=")
		id = strings.TrimRight(strings.TrimSpace(id), "-")
		if ok && (id == pkg || strings.HasPrefix(id, pkg+".")) {
			return "yes"
		}
	}
	return "no"
}

func installed(t *TV, pkg string) string {
	out, err := ask(t, "shell:0 vd_applist")
	if err != nil {
		return ""
	}
	return listed(out, pkg)
}

func ready(ctx context.Context, ip, duid string) (*TV, Details, error) {
	t, err := Read(ctx, ip)
	if err != nil {
		return nil, Details{}, errors.New("Телевізор не відповідає. Увімкніть його й спробуйте ще раз.")
	}
	if t.Standby {
		return nil, Details{}, errors.New("Телевізор у режимі очікування. Увімкніть його пультом і спробуйте ще раз.")
	}
	if t.State != StateReady {
		return nil, Details{}, errors.New("Телевізор більше не приймає з’єднання з цього комп’ютера. Поверніться до вибору ТВ і перевірте режим розробника.")
	}
	d, err := ReadDetails(ctx, ip)
	if err != nil {
		return nil, d, errors.New("Не вдалося прочитати версію телевізора: " + err.Error())
	}
	if duid != "" && d.DUID != "" && d.DUID != duid {
		return nil, d, errors.New("За цією адресою вже інший телевізор. Виберіть ТВ ще раз.")
	}
	return t, d, nil
}

// Job phases.
const (
	PhaseCheck   = "check"
	PhaseSign    = "sign"
	PhaseSend    = "send"
	PhaseInstall = "install"
	PhaseDone    = "done"
	PhaseFailed  = "failed"
)

type Job struct {
	mu sync.Mutex
	JobState
}

type JobState struct {
	Phase   string `json:"phase"`
	Percent int    `json:"percent"`
	Error   string `json:"error"`
	Advice  string `json:"advice"`
	Code    string `json:"code"`   // the TV's own code
	Remove  bool   `json:"remove"` // removing the old copy may help
	Resign  bool   `json:"resign"` // a signature of our own may help
	Was     string `json:"was"`    // was it installed before: yes, no, ""
	Log     string `json:"log"`

	// what runs where, so that another screen can show it
	TV     *TV    `json:"tv"`
	Tizen  string `json:"tizen"`
	DUID   string `json:"duid"`
	Signed bool   `json:"signed"`
}

func NewJob() *Job { return &Job{JobState: JobState{Phase: PhaseCheck}} }

func (j *Job) State() JobState { j.mu.Lock(); defer j.mu.Unlock(); return j.JobState }

func (j *Job) Running() bool {
	p := j.State().Phase
	return p != PhaseDone && p != PhaseFailed
}

func (j *Job) set(f func(*JobState)) { j.mu.Lock(); f(&j.JobState); j.mu.Unlock() }

func (j *Job) fail(e, advice string) {
	j.set(func(s *JobState) { s.Phase, s.Error, s.Advice = PhaseFailed, e, advice })
}

const attempts = 5

var pause = 800 * time.Millisecond

const defaultDir = "/home/owner/share/tmp/sdk_tools"

// Install sends the package and asks the TV to install it. The install command
// itself is sent once and never repeated.
func (j *Job) Install(ctx context.Context, ip, duid, file, pkg string, fits func(tizen string) error, prepare func(d Details) (string, []byte, error)) {
	if !idRe.MatchString(pkg) {
		j.fail("У програми неправильний ідентифікатор.", "")
		return
	}
	t, d, err := ready(ctx, ip, duid)
	if err != nil {
		j.fail(err.Error(), "")
		return
	}
	j.set(func(s *JobState) { s.TV, s.Tizen, s.DUID, s.Signed = t, d.Tizen, d.DUID, prepare != nil })
	if err := fits(d.Tizen); err != nil {
		j.fail(err.Error(), "")
		return
	}
	var profile []byte
	if prepare != nil {
		j.set(func(s *JobState) { s.Phase = PhaseSign })
		if file, profile, err = prepare(d); err != nil {
			j.fail(err.Error(), "")
			return
		}
	}
	f, err := os.Open(file)
	if err != nil {
		j.fail("Не вдалося відкрити файл програми.", "Виберіть його ще раз.")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		j.fail("Не вдалося відкрити файл програми.", "Виберіть його ще раз.")
		return
	}
	dir := strings.TrimRight(d.Capability["sdk_toolpath"], "/")
	if !dirRe.MatchString(dir) || strings.Contains(dir, "..") {
		dir = defaultDir
	}
	remote := dir + "/wgtmaster.wgt"
	profileTo := dir + "/device-profile.xml"
	if v, err := strconv.ParseFloat(d.Tizen, 64); err == nil && v < 3 {
		profileTo = "/home/developer/device-profile.xml"
	}
	if !MethodFor(d.Tizen).PushProfile {
		profile = nil // newer sets find the permission inside the signature
	}

	// The list, the file and the install share one connection: sets drop a link
	// that is opened right after another was closed. Until the install command
	// has been accepted nothing changed on the TV, so starting over is safe.
	var was, out string
	var notes []string
	started := false
	for try := 0; try < attempts && !started; try++ {
		time.Sleep(pause * time.Duration(1+try))
		stage, sent := "з’єднання", int64(0)
		err = func() error {
			c, err := dialSDB(t.MyIP, net.JoinHostPort(t.IP, SDBPort), 5*time.Second)
			if err != nil {
				return err
			}
			defer c.c.Close()
			if try >= 2 {
				c.max = 1400 // the size that fits one network packet
			}
			stage = fmt.Sprintf("передача (блок %d, ТВ заявив %d)", c.max, c.announced)
			if was == "" && try < 2 {
				if l, err := c.run("shell:0 vd_applist"); err == nil {
					was = listed(l, pkg)
				}
			}
			j.set(func(s *JobState) { s.Was, s.Phase, s.Percent = was, PhaseSend, 0 })
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			if len(profile) > 0 {
				stage = "профіль пристрою"
				if err := c.push(bytes.NewReader(profile), int64(len(profile)), profileTo, func(int64) {}); err != nil {
					return err
				}
				stage = fmt.Sprintf("передача (блок %d, ТВ заявив %d)", c.max, c.announced)
			}
			if err := c.push(f, st.Size(), remote, func(done int64) {
				sent = done
				j.set(func(s *JobState) { s.Percent = int(done * 100 / max(st.Size(), 1)) })
			}); err != nil {
				return err
			}
			stage = "команда встановлення"
			run, err := c.open("shell:0 vd_appinstall " + pkg + " " + remote)
			if err != nil {
				return err
			}
			started = true
			j.set(func(s *JobState) { s.Phase, s.Percent = PhaseInstall, 0 })
			out, err = run.follow(3*time.Minute, func(l string) {
				if g := percentRe.FindStringSubmatch(l); g != nil {
					n, _ := strconv.Atoi(g[1])
					j.set(func(s *JobState) { s.Percent = min(n, 100) })
				}
			})
			return err
		}()
		if err != nil && !started {
			notes = append(notes, fmt.Sprintf("спроба %d: %s, надіслано %d з %d: %v", try+1, stage, sent, st.Size(), err))
		}
	}
	if !started {
		j.set(func(s *JobState) { s.Log = strings.Join(notes, "\n") })
		j.fail("Не вдалося передати файл на ТВ.", "Закрийте інші програми, що працюють із ТВ, вимкніть ТВ із розетки на 30 секунд і спробуйте ще раз.")
		return
	}
	if len(notes) > 0 {
		out = strings.Join(notes, "\n") + "\n" + out
	}
	r := judge(out, err, was, prepare != nil)
	if r.Phase == PhaseFailed && r.Code == "" && installed(t, pkg) == "yes" && was == "no" {
		r = JobState{Phase: PhaseDone} // the link broke or the TV said nothing, yet the app is there
	}
	j.set(func(s *JobState) {
		s.Phase, s.Error, s.Advice, s.Code, s.Remove, s.Resign, s.Log = r.Phase, r.Error, r.Advice, r.Code, r.Remove, r.Resign, out
		if err != nil {
			s.Log += "з’єднання: " + err.Error()
		}
		if r.Phase == PhaseDone {
			s.Percent = 100
		}
	})
}

// judge reads the installer's words: the TV reports success to the command even
// when the install failed. Codes follow Apps2Samsung 3.2.1 (MIT).
func judge(out string, link error, was string, ours bool) JobState {
	low := strings.ToLower(out)
	has := func(s string) bool { return strings.Contains(low, s) }
	bad := func(code, e, advice string, remove bool) JobState {
		return JobState{Phase: PhaseFailed, Code: code, Error: e, Advice: advice, Remove: remove}
	}
	badSign := func(code, e string) JobState {
		s := bad(code, e, "Програма може підписати файл заново сертифікатом Samsung саме для вашого ТВ.", false)
		if s.Resign = !ours; ours {
			s.Advice = "Файл уже підписано вашим сертифікатом, але ТВ його не прийняв. Перевірте дату й час на ТВ. Якщо вони правильні, скопіюйте звіт."
		}
		return s
	}
	g := failRe.FindStringSubmatch(low)
	if g == nil && !has("val[fail]") {
		if has("install completed") {
			return JobState{Phase: PhaseDone}
		}
		if link != nil {
			return bad("", "Зв’язок із ТВ обірвався під час встановлення.", "Подивіться на ТВ, чи з’явилася програма. Якщо ні, спробуйте ще раз.", false)
		}
		return bad("", "ТВ не повідомив, чи встановилася програма.", "Подивіться в Apps на ТВ. Якщо її немає, скопіюйте звіт.", false)
	}
	code := ""
	if g != nil {
		code = strings.ReplaceAll(g[1], " ", "")
	}
	conflict := bad(code, "На ТВ уже є ця програма з іншим підписом.", "ТВ не дозволяє оновити її поверх. Можна видалити стару версію й поставити нову, але її налаштування зникнуть.", true)
	switch code {
	case "116":
		return bad(code, "На ТВ недостатньо місця.", "Видаліть непотрібні програми й спробуйте ще раз.", false)
	case "118012", "118,-12", "118011", "118,-11":
		switch {
		case has("same id and different certificate"), has("author certificate not match"):
			return conflict
		case has("not valid yet"):
			return bad(code, "ТВ вважає, що сертифікат ще не почав діяти.", "Перевірте дату й час на ТВ.", false)
		case has("expired"):
			return badSign(code, "Підпис програми прострочений, і ТВ її не прийняв.")
		case has("check certificate error"):
			return badSign(code, "ТВ не довіряє підпису програми.")
		case was == "yes":
			return conflict
		}
		return badSign(code, "ТВ не прийняв підпис програми.")
	case "118022", "118,-22":
		if was == "yes" {
			return conflict
		}
		return bad(code, "ТВ заблокував ідентифікатор цієї програми.", "Можливо, раніше тут стояла версія з іншим підписом. Перевірте в Apps, чи не лишилася вона.", false)
	case "118019", "118,-19":
		return bad(code, "ТВ не зміг прочитати опис програми.", "Найчастіше це означає, що їй потрібен новіший Tizen.", false)
	case "118,-4", "118004":
		return bad(code, "ТВ не дозволив встановити програму.", "Їй потрібен новіший Tizen або сертифікат вищого рівня.", false)
	case "118":
		if was == "yes" {
			return conflict
		}
		return badSign(code, "ТВ відхилив пакет без пояснення, найімовірніше через підпис.")
	}
	return bad(code, "ТВ повідомив про помилку встановлення.", "Скопіюйте звіт, щоб розібратися з кодом.", false)
}

// Remove deletes one app, the one the user is installing.
func Remove(ctx context.Context, ip, duid, pkg string) error {
	if !idRe.MatchString(pkg) {
		return errors.New("Неправильний ідентифікатор програми")
	}
	t, _, err := ready(ctx, ip, duid)
	if err != nil {
		return err
	}
	c, err := connect(t)
	if err != nil {
		return errors.New("ТВ не прийняв з’єднання: " + err.Error())
	}
	defer c.c.Close()
	run, err := c.open("shell:0 vd_appuninstall " + pkg)
	if err != nil {
		return errors.New("ТВ не прийняв команду видалення. Спробуйте ще раз.")
	}
	out, err := run.follow(time.Minute, func(string) {})
	if installed(t, pkg) == "no" {
		return nil
	}
	if err != nil || strings.Contains(strings.ToLower(out), "fail") {
		return errors.New("ТВ не видалив програму. Видаліть її вручну: Apps → налаштування → програма → Видалити.")
	}
	return nil
}

// Launch opens the app on the TV screen.
func Launch(ctx context.Context, ip, duid, app string) error {
	if !idRe.MatchString(app) {
		return errors.New("Неправильний ідентифікатор програми")
	}
	t, _, err := ready(ctx, ip, duid)
	if err != nil {
		return err
	}
	c, err := connect(t)
	if err != nil {
		return errors.New("ТВ не прийняв з’єднання: " + err.Error())
	}
	defer c.c.Close()
	out, err := c.run("shell:0 was_execute " + app)
	low := strings.ToLower(out)
	if strings.Contains(low, "launched") || strings.Contains(low, "launch start") && !strings.Contains(low, "failed") {
		return nil
	}
	if err != nil {
		return errors.New("ТВ не відповів на запуск. Відкрийте програму пультом у Apps.")
	}
	return errors.New("ТВ не запустив програму сам. Відкрийте її пультом у Apps.")
}
