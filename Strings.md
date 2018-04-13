```
rule HelloRule2    // This is an example
{
    strings:
        $my_text_string = "text here"
        $my_hex_string = { E2 34 A1 C8 23 FB }

    condition:
        $my_text_string or $my_hex_string
}
```
This rule will be active when either string is found.
As you can see, you can also add comments.

** Hexadecimal Strings **

** Wildcards**

Acceptable uses for hex-strings are wildcards, which are represented with a "?" mark.

 
```
rule GambitWildcard
{
    strings:
       $hex_string = { EF 44 ?? D8 A? FB }

    condition:
       $hex_string
}
```
This will catch any of the following:

 

EF 44 01 D8 AA FB
EF 44 AA D8 AB FB
**Unknown Length of Wildcard **

Strings with an unknown length can be represented as the following:

 
```
rule MarioJump
{
        strings:
           $hex_string = { F4 23 [4-6] 62 B4 }

        condition:
           $hex_string
}
```
This will catch any of the following:

 

F4 23 01 02 03 04 62 B4
F4 23 AA BB CC DD EE FF 62 B4
Infinite is also possible

 
```
rule BuzzLightyear
{
        strings:
           $hex_string = { F4 23 [-] 62 B4 }

        condition:
           $hex_string
}
```
This will catch any of the following:

 

F4 23 AA FF 62 B4
F4 23 AA AA AA AA AA...FF FF 62 B4
Conditional Strings

You can create 1 to as many statements as you like

 
```
rule WorriedRabbit
{
    strings:
       $hex_string = { BA 21 ( DA BC | C6 ) A5 }

    condition:
       $hex_string
}
```
This will catch any of the following:

 

BA 21 DA BC A5
BA 21 C6 A5
Mixing it all up

You can also combine them all, of course

 
```
rule WorriedGabmitLightyearJump
{
    strings:
       $hex_string = { BA ?? ( DA [2-4] | C6 ) A5 }

    condition:
       $hex_string
}
```
This will catch any of the following:

 

BA 01 DA 01 02 03 04 A5
BA AA C6 A5
BA FF DA 01 02 A5
