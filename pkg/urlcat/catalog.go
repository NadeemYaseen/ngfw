package urlcat

// CatalogEntry is a UT1 category the UI offers (ADR-0089). The lists are © Université Toulouse
// Capitole, CC BY-SA 4.0; descriptions are ours, after UT1's README.
type CatalogEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Security marks categories about threats rather than content.
	Security bool `json:"security,omitempty"`
}

// Attribution is shown wherever the categories are (CC BY-SA 4.0 requires it).
const Attribution = "URL categories: Université Toulouse Capitole blacklists (UT1), CC BY-SA 4.0"

// Catalog lists the UT1 categories offered, by name. Institution-specific lists (the
// university's own white lists, French exam sites) are left out; any valid name still works.
var Catalog = []CatalogEntry{
	{"adult", "Adult and pornographic sites", false},
	{"ads", "Advertising servers", false},
	{"aggressive", "Hate and aggressive content", false},
	{"ai", "Artificial intelligence services and chatbots", false},
	{"astrology", "Astrology and horoscopes", false},
	{"audio-video", "Audio and video streaming", false},
	{"bank", "Online banking", false},
	{"bitcoin", "Cryptocurrency exchanges and services", false},
	{"blog", "Blog hosting", false},
	{"celebrity", "Celebrities and gossip", false},
	{"chat", "Chat and instant messaging", false},
	{"child", "Sites for children", false},
	{"cleaning", "Software to clean computers or traces", false},
	{"cooking", "Cooking and recipes", false},
	{"cryptojacking", "In-browser cryptocurrency mining", true},
	{"dangerous_material", "Weapons and dangerous materials", false},
	{"dating", "Dating", false},
	{"ddos", "Denial-of-service services (booters, stressers)", true},
	{"dialer", "Dialers and premium-rate redirection", true},
	{"doh", "DNS-over-HTTPS resolvers (bypass the appliance's DNS)", true},
	{"download", "Software download sites", false},
	{"drugs", "Drugs", false},
	{"dynamic-dns", "Dynamic DNS providers", false},
	{"educational_games", "Educational games", false},
	{"fakenews", "Fake news", false},
	{"filehosting", "File hosting and sharing", false},
	{"financial", "Finance and stock market", false},
	{"forums", "Forums", false},
	{"gambling", "Gambling and betting", false},
	{"games", "Online games", false},
	{"hacking", "Hacking", true},
	{"jobsearch", "Job search", false},
	{"lingerie", "Lingerie and swimwear", false},
	{"malware", "Malware and phishing", true},
	{"manga", "Manga and comics", false},
	{"marketingware", "Doubtful marketing and spam", false},
	{"mixed_adult", "Sites with some adult content", false},
	{"mobile-phone", "Mobile phone content and ringtones", false},
	{"phishing", "Phishing", true},
	{"press", "News and press", false},
	{"proxy", "Anonymising proxies (bypass the policy)", true},
	{"radio", "Online radio", false},
	{"redirector", "Redirectors and translation proxies (bypass the policy)", true},
	{"remote-control", "Remote control and remote desktop services", false},
	{"residential-proxies", "Residential proxy networks", true},
	{"sect", "Sects", false},
	{"sexual_education", "Sexual education", false},
	{"shopping", "Online shopping", false},
	{"shortener", "URL shorteners", false},
	{"social_networks", "Social networks", false},
	{"sports", "Sports", false},
	{"stalkerware", "Stalkerware and spyware sellers", true},
	{"translation", "Translation sites", false},
	{"update", "Operating system and software updates", false},
	{"violence", "Violence", false},
	{"vpn", "VPN services (bypass the policy)", true},
	{"warez", "Pirated software and media", false},
	{"webhosting", "Web hosting", false},
	{"webmail", "Web mail", false},
}
