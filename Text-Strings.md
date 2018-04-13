An alternative to hex-strings, one can also use text strings.

 
```
rule KimPossible
{
    strings:
        $alert_string = "Whats the Sitch"

    condition:
       $alert_string
}
```
**One can also use the following escape sequences, just like in C:**

**\* **Double Quotes
** Backslash
\t Horizontal Tab
\n New line
\xdd Any byte in hexadecimal notation

Modifiers

**Case-insensitive strings**

By default, Yara is case-sensitive, but you can turn that off.

 
```
rule ThickSkin
{
    strings:
        $strong_string = "Iron" nocase

    condition:
        $strong_string
}
```
**Wide-character strings**

The wide modifer can be used to search for strings encoded with two bytes per character, something typically in many executable binaries. If the string "FatTony" appears encoded as two bytes per character, it will be caught if we use the modifer wide. Let's also add the nocase modifier as "FatTony" might be "fattony" and we wouldn't want to miss that.

 
```
rule FatTony
{
    strings:
        $fat_villain = "FatTony" wide nocase

    condition:
        $fat_villain
}
```
[ ! ] Important: Keep in mind that this modifier interleaves the ASCII codes of the characters in the string with zeroes, it does not support truly UTF-16 strings containing non-English characters. To add a search for strings in both ASCII and wide, use the following:

 
```
rule ASCIIFatTony
{
    strings:
        $fat_villain = "FatTony" wide ascii nocase

    condition:
        $fat_villain
}
```
ASCII is assumed by default so you don't have to add ascii if you want to search for FatTony by ascii alone.

 
```
rule ASCIIFatTony
{
    strings:
        $fat_villain = "FatTony"

    condition:
        $fat_villain
}
```
This works if you want to search without the wide **and nocase** modifiers.

Fullwords Modifier

This modifier will catch on words that DO NOT have prepend and append the word with a character.

 
```
rule ShadyDomain
{
    strings:
        $shady_domain = "faceebook" fullword

    condition:
       $shady_domain
}
```
This will catch any of the following:

 

www.faceebook.com
www.myportal.faceebook.com
https://secure.faceebook.com
This will** NOT catch** any of the following:

 

www.myfaceebook.com
thefaceebook.com
The difference is that that the fullword is prepended or appended by a special character, not a regular character.

**Regular Expression**

Enclosed in forward slashes instead of double quotes, (like Perl Programming), yara allows for RegEx.

 
```
rule RegularShow
{
    strings:
        $re1 = /md5: [0-9a-fA-F]{32}/
        $re2 = /state: (on|off)/

    condition:
        $re1 and $re2
}
```
This will catch any md5 string it finds, in either state.

One can also apply text modifiers such as nocase,** ascii**,** wide**,** **and **fullword **to RegEx as well.

**Metacharacters:**

A metacharacter is a character that has a special meaning (instead of a literal meaning) to a computer program. For RegEx, these are the following meanings

** Quote the next metacharacter
^ Match the beginning of the file
$ Match the end of the file
**\|** Alternation
() Grouping
[] Bracketed character class

**The following quantifiers are also recognized:**

* Match 0 or more times
+ Match 1 or more times
? Match 0 or 1 times
{n} Match exactly n-times
{n, } Match at least n-times
{ ,m} Match at most m-times
{n,m} Match n to m-times.

**The following escape sequences are recognized:**

\t Tab (HT, TAB)
\n New Line (LF, NL)
**\r **Return (CR)
\f Form feed (FF)
\a Alarm bell
\xNN Character whose ordinal number is the given hexadecimal number

**These are the recognized character classes:**

\w Match a _word _character (alphanumeric plus "_")
\W Match a non-word character
\s Match a whitespace character
\S Match a non-whitespace character
**\d **Match a decimal digit character
\D Match a non-digit character
\b Match a word boundary
\B Match except at a word boundary

**Sets of strings**

If the event where you want a certain number of strings from a list to be hit, you can implement the following:

 
```
rule MigosPresent
{
    strings:
        $m1 = "Quavo"
        $m2 = "Offset"
        $m3 = "Takeoff"

    condition:
        2 of ($m1,$m2,$m3)
}
```
If any of the two Migos members are present, then the Migos are present.

You can also use wildcards to represent a set. Used this way, you would use the * wildcard.

 
```
rule MigosPresent
{
    strings:
        $m1 = "Quavo"
        $m2 = "Offset"
        $m3 = "Takeoff"

    condition:
        2 of ($m*)
}
```
To represent all variables in strings, you can use the them keyword.

 
```
rule ThreeRappersPresent
{
    strings:
        $m1 = "Quavo"
        $m2 = "Offset"
        $m3 = "Takeoff"
        $q1 = "Cardi B"

    condition:
        3 of them // equivalent to 3 of ($*)
}
```
Any expression that returns a numeric value can be used. Here is an example of the keywords any and **all **being used.

 
```
rule Squad
{
    strings:
        $m1 = "Quavo"
        $m2 = "Offset"
        $m3 = "Takeoff"
        $q1 = "Cardi B"

    condition:
        3 of them // equivalent to 3 of ($*)
        all of them
        any of ($*) and 2 of ($*)    // Fancy way of using any in a rule that requires 3.
}
```
Anonymous strings with of and for...of

If the event where you are not specifically referencing strings, you can just use $ to reference them all.

 
```
rule AnonymousStrings
{
    strings:
        $ = "dummy1"
        $ = "dummy2"

    condition:
        1 of them
}
```