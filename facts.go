package main

// The values that the facts of a feed may have. feeds.json has them as text, so the check compares it with the list below each type.

// Method is how a list is made.
type Method string

const (
	MethodHoneypot  Method = "honeypot"
	MethodCurated   Method = "curated"
	MethodAutomatic Method = "automatic"
	MethodCompiled  Method = "compiled"
)

var methods = []Method{
	MethodHoneypot, MethodCurated, MethodAutomatic, MethodCompiled,
}

// CommercialUse is whether the terms of a list allow commercial use.
type CommercialUse string

const (
	CommercialUseYes     CommercialUse = "yes"
	CommercialUseNo      CommercialUse = "no"
	CommercialUseUnknown CommercialUse = "unknown"
)

var commercialUses = []CommercialUse{
	CommercialUseYes, CommercialUseNo, CommercialUseUnknown,
}

// License is the SPDX ID of a license, one with "+" for its later versions too, or one of the first two. Add a constant, and its entry in the list below, when a feed has it.
type License string

const (
	LicenseCustom         License = "custom"
	LicenseUnknown        License = "unknown"
	LicenseAGPL3Only      License = "AGPL-3.0-only"
	LicenseAGPL3OrLater   License = "AGPL-3.0-or-later"
	LicenseApache2        License = "Apache-2.0"
	LicenseBSD2Clause     License = "BSD-2-Clause"
	LicenseBSD3Clause     License = "BSD-3-Clause"
	LicenseCCBY3          License = "CC-BY-3.0"
	LicenseCCBY4          License = "CC-BY-4.0"
	LicenseCCBYNC4        License = "CC-BY-NC-4.0"
	LicenseCCBYNCSA4      License = "CC-BY-NC-SA-4.0"
	LicenseCCBYSA3        License = "CC-BY-SA-3.0"
	LicenseCCBYSA3OrLater License = "CC-BY-SA-3.0+"
	LicenseCCBYSA4        License = "CC-BY-SA-4.0"
	LicenseCC0            License = "CC0-1.0"
	LicenseGPL2Only       License = "GPL-2.0-only"
	LicenseGPL2OrLater    License = "GPL-2.0-or-later"
	LicenseGPL3Only       License = "GPL-3.0-only"
	LicenseGPL3OrLater    License = "GPL-3.0-or-later"
	LicenseISC            License = "ISC"
	LicenseLGPL3Only      License = "LGPL-3.0-only"
	LicenseLGPL3OrLater   License = "LGPL-3.0-or-later"
	LicenseMIT            License = "MIT"
	LicenseMPL2           License = "MPL-2.0"
	LicenseUnlicense      License = "Unlicense"
	LicenseWTFPL          License = "WTFPL"
)

// licenses are the SPDX IDs, without LicenseCustom and LicenseUnknown, which cannot be one of several.
var licenses = []License{
	LicenseAGPL3Only, LicenseAGPL3OrLater, LicenseApache2, LicenseBSD2Clause, LicenseBSD3Clause,
	LicenseCCBY3, LicenseCCBY4, LicenseCCBYNC4, LicenseCCBYNCSA4, LicenseCCBYSA3,
	LicenseCCBYSA3OrLater, LicenseCCBYSA4, LicenseCC0, LicenseGPL2Only, LicenseGPL2OrLater,
	LicenseGPL3Only, LicenseGPL3OrLater, LicenseISC, LicenseLGPL3Only, LicenseLGPL3OrLater,
	LicenseMIT, LicenseMPL2, LicenseUnlicense, LicenseWTFPL,
}

// Language is the code of ISO 639 of a language: "dk" is a country. Add a constant, and its entry in the list below, when a feed has it.
type Language string

const (
	LanguageArabic          Language = "ar"
	LanguageBulgarian       Language = "bg"
	LanguageCzech           Language = "cs"
	LanguageDanish          Language = "da"
	LanguageGerman          Language = "de"
	LanguageGreek           Language = "el"
	LanguageSpanish         Language = "es"
	LanguageFinnish         Language = "fi"
	LanguageFaroese         Language = "fo"
	LanguageFrench          Language = "fr"
	LanguageHebrew          Language = "he"
	LanguageIndonesian      Language = "id"
	LanguageIcelandic       Language = "is"
	LanguageItalian         Language = "it"
	LanguageJapanese        Language = "ja"
	LanguageKazakh          Language = "kk"
	LanguageLithuanian      Language = "lt"
	LanguageLatvian         Language = "lv"
	LanguageMalay           Language = "ms"
	LanguageNorwegianBokmal Language = "nb"
	LanguageDutch           Language = "nl"
	LanguagePolish          Language = "pl"
	LanguagePortuguese      Language = "pt"
	LanguageRussian         Language = "ru"
	LanguageSlovak          Language = "sk"
	LanguageSwedish         Language = "sv"
	LanguageTurkish         Language = "tr"
	LanguageUkrainian       Language = "uk"
	LanguageUzbek           Language = "uz"
	LanguageVietnamese      Language = "vi"
	LanguageChinese         Language = "zh"
)

var languages = []Language{
	LanguageArabic, LanguageBulgarian, LanguageCzech, LanguageDanish, LanguageGerman,
	LanguageGreek, LanguageSpanish, LanguageFinnish, LanguageFaroese, LanguageFrench, LanguageHebrew,
	LanguageIndonesian, LanguageIcelandic, LanguageItalian, LanguageJapanese, LanguageKazakh,
	LanguageLithuanian, LanguageLatvian, LanguageMalay, LanguageNorwegianBokmal, LanguageDutch,
	LanguagePolish, LanguagePortuguese, LanguageRussian, LanguageSlovak, LanguageSwedish,
	LanguageTurkish, LanguageUkrainian, LanguageUzbek, LanguageVietnamese, LanguageChinese,
}
