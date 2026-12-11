#import "../template.typ": *

= Bibliographic References <sec:bibliography>

#bibliography("../references.bib", title: none, style: "../references.csl")

= License <sec:license>

The implementation of the Entropy Source and DRNG Manager, all support
mechanisms, the test cases and the documentation are subject to the following
license.

Copyright Stephan Müller \<smueller\@chronox.de\>, 2018–2026.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

+ Redistributions of source code must retain the above copyright notice,
  this list of conditions and the following disclaimer.

+ Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

+ The name of the author may not be used to endorse or promote products
  derived from this software without specific prior written permission.

#par(first-line-indent: 0pt)[ALTERNATIVELY, this product may be distributed
under the terms of the GNU General Public License version 2, in which case the
provisions of the GPL are required INSTEAD OF the above restrictions. (This
clause is necessary due to a potential bad interaction between the GPL and the
restrictions contained in a BSD-style copyright.)]

THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS FOR A PARTICULAR PURPOSE, ALL OF WHICH ARE HEREBY DISCLAIMED. IN NO
EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

The xoshiro256++ PRNG is derived from the code written in 2019 by David
Blackman and Sebastiano Vigna, who dedicated all copyright and related and
neighboring rights to it to the public domain worldwide.
