# Changelog

## Unreleased

### Features

* detection loop: keep Windows and Linux labs in one `labs.json`, select the platform lab per module, and place guest SSH for both in the same file
* detection loop: debug Linux payloads over PenguinBox SSH with bash commands and Linux file reads
* Go agent: build on demand from shipped go_agent source with build.py and garble; generate enables tags for selected P2P, channel, DoH, ECH, and custom transport features
* operator kit: ship garble, the Go toolchain, and editable go_agent source; skip prebuilt agent stubs by default
* detection loop: default stager dynload to auto/glibc 2.17, expose C agent glibc/dynload options, and add glibc plus container-host DNS knowledge
* C agent: default glibc builds to ABI 2.17 with `DYNLOAD_MODE=auto` so one artifact loads on old and current hosts
* detection loop: run `stager_linux` with an embedded C agent PIC, PenguinBox Tracee/Falco telemetry, Linux findings, and platform-tagged traces
* malasada: move the Linux shellcode converter into an editable producer module and ship the Go toolchain in the operator kit

## [6.0.0](https://github.com/jm33-m0/emp3r0r/compare/v5.13.1...v6.0.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **socks:** bind to wg interface only
* **build:** make `MagicString` consistent on builder machine, enabling major version stability
* **operator:** support multi-operator mode

### Features

* **agent:** add portable RISC-V BOF execution module and agent support ([feb25ca](https://github.com/jm33-m0/emp3r0r/commit/feb25ca370041cba156c95892983b45fd0528b8f))
* **agent:** build Go payloads on demand from shipped source ([43c31bb](https://github.com/jm33-m0/emp3r0r/commit/43c31bbec2d212764b367fddc969c6fe596171d6))
* **agent:** experimental C agent headers ([4d2cb08](https://github.com/jm33-m0/emp3r0r/commit/4d2cb083db72d408b4412d969de3b12e458660bf))
* **agent:** let each agent choose its offline grace ([3d03144](https://github.com/jm33-m0/emp3r0r/commit/3d03144a5e56c3f1aaf08c2f810ef9bb93ba8493))
* **agent:** report the binary implementation ([669ac70](https://github.com/jm33-m0/emp3r0r/commit/669ac703fd5ebfad53a5f5832d9ed45d4c5ce8b7))
* **agent:** stream transfers and verify digests after the job ([8f94b2f](https://github.com/jm33-m0/emp3r0r/commit/8f94b2f9561d751b0d6ebf367bb20150a06cd95b))
* **agent:** use tinycbor ([29e69d4](https://github.com/jm33-m0/emp3r0r/commit/29e69d4626101ce6be96d795784e5d6e7483d04e))
* **ai:** add MCP to emp3r0r ([95ffd80](https://github.com/jm33-m0/emp3r0r/commit/95ffd8031f433687e3fc3846e81705504d0caf90))
* **ai:** integrate basic `ask` AI chatbot and OPSEC rules ([a1a63ec](https://github.com/jm33-m0/emp3r0r/commit/a1a63eccbc6030b882ace3c0cde6c9d092c7f67b))
* **bof:** add SA linux BOFs (TrustedSec) ([5bb4e02](https://github.com/jm33-m0/emp3r0r/commit/5bb4e02cb24e9160227d02bd8bc742033df5c7a8))
* **bof:** linux agent now doesn't ship bof loader. the old CGO loader is a module like coffloader ([a8f7b0f](https://github.com/jm33-m0/emp3r0r/commit/a8f7b0fb8bba6eeee7574a0136df874c5c89185e))
* **builder:** support platform-split C agent ([8a93c52](https://github.com/jm33-m0/emp3r0r/commit/8a93c527d67dea60717ccef7261502028e71193d))
* **c_agent:** `so` format and PIC (malasada) ([a45babf](https://github.com/jm33-m0/emp3r0r/commit/a45babff8d89a36f61311ff64408be6f81a759f2))
* **c_agent:** add modular Windows stack-spoofing providers ([e50a162](https://github.com/jm33-m0/emp3r0r/commit/e50a16283f0851263c42f30c41da23eeb66e8582))
* **c_agent:** add put and the get_file BOF ([5e7dbd5](https://github.com/jm33-m0/emp3r0r/commit/5e7dbd5e858f9ffee6d8ae38a5fe35562ce8f72b))
* **c_agent:** add relay/exec host primitives and a mask gate ([696a6cb](https://github.com/jm33-m0/emp3r0r/commit/696a6cb38f8d4ece1f9e3f152b684b8733f29966))
* **c_agent:** add Windows DLL format ([053dab0](https://github.com/jm33-m0/emp3r0r/commit/053dab095ed452078ce7c12d950f2f2ad6d0ed40))
* **c_agent:** add Windows hosted backend ([9e4133f](https://github.com/jm33-m0/emp3r0r/commit/9e4133ffa294dc8adcfeaa074543c347bb29cad6))
* **c_agent:** C agent builder ([f12a98c](https://github.com/jm33-m0/emp3r0r/commit/f12a98c30d7861028a9c700fe879353f733d60a8))
* **c_agent:** cache module payloads in memfs ([a05f937](https://github.com/jm33-m0/emp3r0r/commit/a05f937de5fb65dff0f360b89fb62561a39e6925))
* **c_agent:** complete native Windows backend and coverage ([a74b055](https://github.com/jm33-m0/emp3r0r/commit/a74b0559b46789376502c85a3ac85eed57dcedd3))
* **c_agent:** cooperate with stager sleep mask and preserve identity ([1e65c1c](https://github.com/jm33-m0/emp3r0r/commit/1e65c1c8cdc100b54be8fdf630d6e5f7bf17c72a))
* **c_agent:** DoH support for domain resolution ([97f796e](https://github.com/jm33-m0/emp3r0r/commit/97f796e8dcb895445173cba1daa47cbc64e1e27d))
* **c_agent:** export main for c-shared producers ([12fc8ca](https://github.com/jm33-m0/emp3r0r/commit/12fc8ca32948170c8de6e6dbb4327a4d699c3e25))
* **c_agent:** implement basic c2 functions ([b88b926](https://github.com/jm33-m0/emp3r0r/commit/b88b926958b098d5723a962d50ca8780015cb221))
* **c_agent:** introducing C agent for emp3r0r (WIP) ([b44d364](https://github.com/jm33-m0/emp3r0r/commit/b44d3649d339269a197d8b1b9c0fdeb34ef602cb))
* **c_agent:** musl libc ([067ad0d](https://github.com/jm33-m0/emp3r0r/commit/067ad0da51746d3141769c45194d1984b0a18bf0))
* **c_agent:** refactor C agent build ([24988b7](https://github.com/jm33-m0/emp3r0r/commit/24988b77a233a675085c889d4f0c738d4592a5bb))
* **c_agent:** stream sessions and expose the BOF host bridge ([4f796d3](https://github.com/jm33-m0/emp3r0r/commit/4f796d38c6be9576085aa7db209739aa3e03eed6))
* **c_agent:** use native WinHTTP on Windows ([3247ff0](https://github.com/jm33-m0/emp3r0r/commit/3247ff02477e4366558187ec7c7ccf955d1deea2))
* **c2:** add QUIC C2 transport ([87735f4](https://github.com/jm33-m0/emp3r0r/commit/87735f47562679b78135d35ebc75186207104230))
* **c2:** complete user-defined transports and add C Tor provider ([e9f7770](https://github.com/jm33-m0/emp3r0r/commit/e9f7770ba910b3d1d081c33231c0313c4289c953))
* **c2:** remove legacy tor/cdnproxy/kcp C2 transports ([4b94d8f](https://github.com/jm33-m0/emp3r0r/commit/4b94d8fa6956b5ac40c45105beae68d4089094bd))
* **c2:** standardize c2 protocol ([3743af9](https://github.com/jm33-m0/emp3r0r/commit/3743af9c7b1b81113ce37e59ec59267c6d00af25))
* **cc:** pivot C agents through the socks5 BOF ([15ea734](https://github.com/jm33-m0/emp3r0r/commit/15ea734f4f5ca9e74135e228e5711a30a9942ce7))
* **cc:** route filesystem commands to Go or C BOFs ([ef1c64a](https://github.com/jm33-m0/emp3r0r/commit/ef1c64a807a8ffb207c1838ed4e6d66df600bf42))
* **cc:** run exec on a C agent through the exec BOF ([a4bdce9](https://github.com/jm33-m0/emp3r0r/commit/a4bdce9725c4f469d7b6963e0bdc9297e376e7e3))
* **cli:** print payload size ([e128f0d](https://github.com/jm33-m0/emp3r0r/commit/e128f0d90e6d3a3f97df1fc26208eca836b83f67))
* **crypto:** validate SHA-256 hex digests ([94d2191](https://github.com/jm33-m0/emp3r0r/commit/94d21910464cbaf0ebede3de942ef470ba7fbd6b))
* descriptive payload naming ([47eb0d1](https://github.com/jm33-m0/emp3r0r/commit/47eb0d181d88f38791a9b74d286ceefe83d21700))
* **detection:** add Linux glibc and container host guidance ([0085c7d](https://github.com/jm33-m0/emp3r0r/commit/0085c7d3475aaaad6ff354d1903747129732f381))
* **detection:** adopt round protocol, manifest-driven preflight, per-run agent rotation, and candidate debugging ([8f06366](https://github.com/jm33-m0/emp3r0r/commit/8f063663b53af31969920fb2afd8c9903c820fef))
* **detection:** coexist platform labs and name loop windows ([73f846b](https://github.com/jm33-m0/emp3r0r/commit/73f846bfbc5b40d7f81c496be92276299b61154e))
* **detection:** expose Go agent source to loop workers ([98acc47](https://github.com/jm33-m0/emp3r0r/commit/98acc4736a2b51c70775cb856f683b3740846feb))
* **detection:** run Linux payloads in PenguinBox ([47c45ce](https://github.com/jm33-m0/emp3r0r/commit/47c45cefb27ed9cb6796c31b4f5dce603193efda))
* **detection:** standardize lab telemetry and defaults ([5f5f843](https://github.com/jm33-m0/emp3r0r/commit/5f5f8439f870c13990a0e73381bec6a28ddb3567))
* **ech:** ECH support in C2 channels; both utls/tls are supported ([1cd7b04](https://github.com/jm33-m0/emp3r0r/commit/1cd7b043fc6ac9c4b3db257a1d83a6d1b70d50d3))
* enhance detect feedback loop ([95bce71](https://github.com/jm33-m0/emp3r0r/commit/95bce7172aa04bf459e67b140abcca95d92deff3))
* **evasion:** add git version control ([37782d2](https://github.com/jm33-m0/emp3r0r/commit/37782d2a4efca6aee5e95b37600b917d2d44a057))
* **evasion:** add knowledge base to `detect_loop` ([42e8b16](https://github.com/jm33-m0/emp3r0r/commit/42e8b168c85c93f07935454cccb50f0009b2cc97))
* **evasion:** initial implementation of subagents in the loop ([0cf2c5f](https://github.com/jm33-m0/emp3r0r/commit/0cf2c5f927d275c1eed567967e88d80da55257bb))
* **exec:** move command execution into exec BOF ([1aa9637](https://github.com/jm33-m0/emp3r0r/commit/1aa96372b341b421ad3e55bc63732e1833a2b894))
* initial implementation of a detection feedback loop for AI-powered evasion ([d96c1db](https://github.com/jm33-m0/emp3r0r/commit/d96c1db52730c526ae118ffb63662b034ed7cf58))
* **live:** bound agent round trips by the poll interval ([49311c9](https://github.com/jm33-m0/emp3r0r/commit/49311c9ad02128a6361d21ac9296281ec1126f86))
* **malasada:** ship editable Linux shellcode producer ([e5a0a0e](https://github.com/jm33-m0/emp3r0r/commit/e5a0a0eb211b88765113ffa2e5397e8145137404))
* **module:** add donut source for `detect_loop` ([8d8675f](https://github.com/jm33-m0/emp3r0r/commit/8d8675fe8d8554e8590ec6708f70d3095a100237))
* **module:** add programmatic module dispatch, OPSEC metadata, and job ID tracking ([157fb35](https://github.com/jm33-m0/emp3r0r/commit/157fb352c53155cf3742eaa66360e5fe8fc9f5cb))
* **modules:** add filesystem BOF collection ([cbcf6a5](https://github.com/jm33-m0/emp3r0r/commit/cbcf6a5c6f1fed704f027f20824ec1a875257393))
* **modules:** add the exec BOF with shell and direct modes ([3d0c1a6](https://github.com/jm33-m0/emp3r0r/commit/3d0c1a63cec99965321dd00e84c8cfef31dea8a8))
* **modules:** internal parameters and per-agent hosted payloads ([df3f105](https://github.com/jm33-m0/emp3r0r/commit/df3f105ef15256057ffe81f108dab49a4437982b))
* **operator:** add server side logging for operators ([a9c8298](https://github.com/jm33-m0/emp3r0r/commit/a9c82984e24c6b9750fdfe305faf0d9001b70aa4))
* **operator:** make agent list columns dynamic ([ff0d32c](https://github.com/jm33-m0/emp3r0r/commit/ff0d32c0014f460b2f4b5d14bdfb4df8c723bf44))
* **operator:** remove mTLS ([ed4a5b9](https://github.com/jm33-m0/emp3r0r/commit/ed4a5b9dc3ab474c2f0dd173db18b97ecb4e4c5a))
* **operator:** run get through the get_file module ([5acc9df](https://github.com/jm33-m0/emp3r0r/commit/5acc9df9ccd8124d7d65ef588f1af5ae9f6e9727))
* **operator:** support multi-operator mode ([c34f7e3](https://github.com/jm33-m0/emp3r0r/commit/c34f7e3e1c45f97662f4862383ff018eb20dbfc7))
* **relay:** serve only operator-registered downloads ([46975f2](https://github.com/jm33-m0/emp3r0r/commit/46975f23a18ac068d5a7c60b09fe294584094fe8))
* retain verified cycles and record loop ([edec05b](https://github.com/jm33-m0/emp3r0r/commit/edec05bb75808bbfbe4fcbd35178ebe7c7ed06d8))
* **sleep:** mask as much as possible ([7f58115](https://github.com/jm33-m0/emp3r0r/commit/7f58115e5a1f97ad0efa19602211bcdeb3e6e9ba))
* **stager:** add pluggable sleep mask and local PIC payloads ([a1b63eb](https://github.com/jm33-m0/emp3r0r/commit/a1b63eb5defd8059f48a1791517d1078c1fddd32))
* **transport:** add pluggable agent dialers and external C2 bridges ([e437b95](https://github.com/jm33-m0/emp3r0r/commit/e437b95515bfd36d45bd92406063587a4b7bd561))


### Bug Fixes

* `exec` is not supported by rvvm, reject ([45bf7bd](https://github.com/jm33-m0/emp3r0r/commit/45bf7bd8e4a203a347187e48e45a9457a29e53f5))
* `producer-swap` causing failed cycle ([aa97f9a](https://github.com/jm33-m0/emp3r0r/commit/aa97f9ab5dbed2a3012d97acd0e46fbf4bedb3e6))
* accept a live check-in as final payload health ([635de49](https://github.com/jm33-m0/emp3r0r/commit/635de4996a10e0319b45793fffe1a93d01776dac))
* add malasada stage0 source for model to edit ([e922b2e](https://github.com/jm33-m0/emp3r0r/commit/e922b2e3fb1683e34aea0b9d2bd38a3feab3e631))
* **agent:** drop heartbeats and honour agent-reported grace ([0177813](https://github.com/jm33-m0/emp3r0r/commit/0177813352240e430a34652f0ed4c9b18512ee0e))
* **agent:** expose Go build tags to generate and detection ([3a9ee3f](https://github.com/jm33-m0/emp3r0r/commit/3a9ee3fbaa675f9e76f7bf0e40db4960de285277))
* **agent:** expose loop tags over MCP and tidy generate ([012fcae](https://github.com/jm33-m0/emp3r0r/commit/012fcae5d79156cdfe13f8dd1910689897995b59))
* **agent:** length-prefix the agent build config blob ([f56a5a1](https://github.com/jm33-m0/emp3r0r/commit/f56a5a1c8bbec358e11141bf99bca6b16c5014c8))
* **agent:** only notify on first check-in ([4e36c1d](https://github.com/jm33-m0/emp3r0r/commit/4e36c1d4ea9dbe73989dc4f4bbeaa5e23613acc1))
* AI slop alters C2 address during loop for unknown reason ([2dd3320](https://github.com/jm33-m0/emp3r0r/commit/2dd3320ecdea5362878cb670e62972b6704dc28d))
* **ai:** consolidate module/tool help ([493897e](https://github.com/jm33-m0/emp3r0r/commit/493897e293cd8a678653343bea56a63fd02b1633))
* **ai:** optimize module workflows ([3efd549](https://github.com/jm33-m0/emp3r0r/commit/3efd549ab5d9887fbcdda0632b123ad1275d8dd4))
* **ai:** refine mcp instructions ([9a44ac6](https://github.com/jm33-m0/emp3r0r/commit/9a44ac62597b9da25ff4137f9aed5aad427e867b))
* **ai:** refine operator skills to improve agent efficiency ([84faa7a](https://github.com/jm33-m0/emp3r0r/commit/84faa7ae0855522ccf6bbe125abe7f0241bd694b))
* **ai:** remove `ask` and consolidate everything into mcp ([cf302ac](https://github.com/jm33-m0/emp3r0r/commit/cf302acc2c4d5fa4727f140a136e75238b67fa59))
* **ai:** remove confusing MCP rules ([f6a0202](https://github.com/jm33-m0/emp3r0r/commit/f6a0202b56ec15ad0e5b51e751a49e16867edc04))
* **ai:** remove tool-call budget wording from agent prompts ([a8d5841](https://github.com/jm33-m0/emp3r0r/commit/a8d5841a91af59786fdf0f8e456d73c6a808ae9f))
* **ai:** screen mcp actions ([464c223](https://github.com/jm33-m0/emp3r0r/commit/464c223afdab2c0620e94f04020604bdedf43b22))
* **ai:** tell ai how to use `generate` ([4e301d6](https://github.com/jm33-m0/emp3r0r/commit/4e301d680ab1c044e79c71df91db175617479a1a))
* **ai:** tell ai how to use local modules ([0eadd9e](https://github.com/jm33-m0/emp3r0r/commit/0eadd9e9b6cd48b9678c90b1c9c49a46974f3c18))
* attribute dynamic regions and gate medium finding ([220ed00](https://github.com/jm33-m0/emp3r0r/commit/220ed0068da95ef0fef52d5004aaee0286bf94ce))
* attribute findings to analyser ([4e32568](https://github.com/jm33-m0/emp3r0r/commit/4e32568cb6a83e1b19f7826b1259b900658152cf))
* attribute litterbox uploads and surface rededr behavior ([3c6e548](https://github.com/jm33-m0/emp3r0r/commit/3c6e5488350ba6e7b0bc7d606f87499ebf495432))
* auto-resolve shellcode producer dir ([6811518](https://github.com/jm33-m0/emp3r0r/commit/68115185ed26d52ee0d55e3c919aa173ffa2854a))
* avoid SSE2 ([6e58220](https://github.com/jm33-m0/emp3r0r/commit/6e58220959721b893139905aff80da9753e5fca9))
* **bof:** build without instrumentation ([fedce38](https://github.com/jm33-m0/emp3r0r/commit/fedce38536e81edbb51048446d108af1daf8f6f7))
* **bof:** C agent BOF arg parsing error ([89d8309](https://github.com/jm33-m0/emp3r0r/commit/89d83098f94d7473c4a5708b9f2e0862a4e23503))
* **bof:** c agent cant run BOFs ([6320bb3](https://github.com/jm33-m0/emp3r0r/commit/6320bb35028d8592029fc01c340da1a317d9fbd5))
* **bof:** linux bof loader should report clear error for static agents ([7c806d6](https://github.com/jm33-m0/emp3r0r/commit/7c806d674689522ff3f578a787af594dfb8c3e60))
* **bof:** remove identifiable artifacts; w^x segment packing ([aa732a2](https://github.com/jm33-m0/emp3r0r/commit/aa732a27ff7669e2d1e903e93d6b40ab1d48b7d6))
* **bof:** return meaningful errors ([40d7033](https://github.com/jm33-m0/emp3r0r/commit/40d7033afd71a5be83e5a33b8af47805763d5eb9))
* **bof:** revamp riscv BOF loader to use musl ([3264a75](https://github.com/jm33-m0/emp3r0r/commit/3264a758d5e6d74fc6f7cd075d8ef32f3b085421))
* bound artifact pruning; fix baseline test ([870cedd](https://github.com/jm33-m0/emp3r0r/commit/870cedd4724eab52a3864b37cac697becdf5e2d9))
* **builder:** filter credentials from C agent build env ([a79f21c](https://github.com/jm33-m0/emp3r0r/commit/a79f21c92da2575a898b938579aeffe91e1541d2))
* **build:** keep magic string out of agent build argv ([9e44f69](https://github.com/jm33-m0/emp3r0r/commit/9e44f69de71a53b7e74fc48d6d8348d98fcece73))
* **build:** make `MagicString` consistent on builder machine, enabling major version stability ([0ec540d](https://github.com/jm33-m0/emp3r0r/commit/0ec540d895aedc3ad880fea0967440f59936f2d1))
* **build:** package garble as a file ([e8ce139](https://github.com/jm33-m0/emp3r0r/commit/e8ce139d97d8e759c79ac88b131415a65e2791dc))
* **build:** use `with_*` build tags to make it more intuitive ([4042287](https://github.com/jm33-m0/emp3r0r/commit/4042287f145d870913d1e1c9d9db3627e2cad728))
* **build:** validate payload magic string and skip persist ([4e958fc](https://github.com/jm33-m0/emp3r0r/commit/4e958fc7915573aef5eea9e94534723390c70ef1))
* **c_agent:** `getgroups` returns empty string ([7942ae5](https://github.com/jm33-m0/emp3r0r/commit/7942ae5a24fe7ec78c37e2b027968415c858e28f))
* **c_agent:** add missing syscalls for rvvm ([1eb7e70](https://github.com/jm33-m0/emp3r0r/commit/1eb7e70f8007dbd03a48ea5a498512d3b25b3e01))
* **c_agent:** apply HTTP profile from config block ([bac659f](https://github.com/jm33-m0/emp3r0r/commit/bac659f72b06be27573391ce34a33b9eb0395835))
* **c_agent:** BOF relocation issue ([dae85fc](https://github.com/jm33-m0/emp3r0r/commit/dae85fc9c804ef7bbb6a4aed1c3fa4f8a5cf507d))
* **c_agent:** bound formatted output and use the Windows CRT formatter ([8712216](https://github.com/jm33-m0/emp3r0r/commit/8712216103809718c41301d18c8d4d3cf6199a74))
* **c_agent:** bound module workers and harden identity contexts ([4c70893](https://github.com/jm33-m0/emp3r0r/commit/4c708933766c71109e143892e59386b56ffb6113))
* **c_agent:** bound permission and config buffers, map RX segments readable ([d3ba696](https://github.com/jm33-m0/emp3r0r/commit/d3ba6969dc7da9dfe67db2462437525f227a846a))
* **c_agent:** decoder bug ([0245e1c](https://github.com/jm33-m0/emp3r0r/commit/0245e1c867936b03f8262b48be02f85609940a09))
* **c_agent:** enter Nt stubs at their syscall instruction ([ee7d56b](https://github.com/jm33-m0/emp3r0r/commit/ee7d56b449ef84309519e9c48349eeeee1c15927))
* **c_agent:** harden key bounds ([62d1639](https://github.com/jm33-m0/emp3r0r/commit/62d1639dbd64c345c9f0e3f457e1a862eec0e952))
* **c_agent:** increase test/fuzz coverage and improve robustness ([720d7d7](https://github.com/jm33-m0/emp3r0r/commit/720d7d716b30f362b3a4e7aa9be670d90839fb13))
* **c_agent:** openssl agent crashes on exit ([7babf67](https://github.com/jm33-m0/emp3r0r/commit/7babf67acf22726c9f3088b0743525e39f593142))
* **c_agent:** openssl not found in older environments ([fc69ffb](https://github.com/jm33-m0/emp3r0r/commit/fc69ffb558a6f566f803029b9a74194fa27fa03c))
* **c_agent:** remove `memfd` bullshit introduced by AI slop ([fdf29a8](https://github.com/jm33-m0/emp3r0r/commit/fdf29a8b14c18edadd9cf9cebec79e13dd114b37))
* **c_agent:** reserve gzip trailer space in miniz and harden packer helpers ([2873d19](https://github.com/jm33-m0/emp3r0r/commit/2873d192e6f68a0c2f88503168a31de7068c3dc7))
* **c_agent:** resolve WinHTTP at runtime ([0bd4954](https://github.com/jm33-m0/emp3r0r/commit/0bd4954e53d281239888470ef08128ff1da9e5dd))
* **c_agent:** stream operator file downloads ([9f9ac7f](https://github.com/jm33-m0/emp3r0r/commit/9f9ac7f9a9ff7eecf1b2f5d8de1519fe5c2eb230))
* **c_agent:** sysinfo ([90af0c6](https://github.com/jm33-m0/emp3r0r/commit/90af0c63db015c3f851f5e58f8e639394bdeb0a3))
* **c2:** bound per-agent rate-limiter state ([475f387](https://github.com/jm33-m0/emp3r0r/commit/475f3871ee1c597ee7b72a2f3e661002c8bd33ac))
* **c2:** non-http transports are not started automatically ([f14e187](https://github.com/jm33-m0/emp3r0r/commit/f14e187d20601975a6b193c2d632d179223a9bac))
* **c2:** packet padding ([4cafb21](https://github.com/jm33-m0/emp3r0r/commit/4cafb216d0ed757c9cfd6c69ff6825f0c8f8e410))
* **c2:** remove unnecessary b64 encoding ([4f922dd](https://github.com/jm33-m0/emp3r0r/commit/4f922dd4fd6f7cac86e70dcebd12a9471d6719a2))
* **c2:** renew TLS certificates and support explicit https C2 URLs ([6b96e61](https://github.com/jm33-m0/emp3r0r/commit/6b96e618bc1b26f540498b4f7d6c9c782e36174f))
* **c2:** serve h2conn and http_poll from the TLS frontend ([42fb7d9](https://github.com/jm33-m0/emp3r0r/commit/42fb7d92ff8e636ad8da59e905b6a86777839bb7))
* **c2transport:** cap P2P file response allocation in FetchFilePeerWithEndpoint ([1176794](https://github.com/jm33-m0/emp3r0r/commit/11767940c853437ac285a89bff563e2670b75341))
* **c2:** treat nil C transport options as empty ([2c61e97](https://github.com/jm33-m0/emp3r0r/commit/2c61e97ec7f8705b42bd03a6677976e471641798))
* **c2:** use Unix milliseconds for easy parsing in C ([5283458](https://github.com/jm33-m0/emp3r0r/commit/52834583fa7ab66c7342925485dfd9dbf92c4c0e))
* **cc:** bind hosted downloads to one agent and one owner ([470ba2d](https://github.com/jm33-m0/emp3r0r/commit/470ba2d7ec7f2161aaab070d8a08a1d8fc69b25c))
* **cc:** harden ParseCmd quote/escape parsing and reject invalid SOCKS5 domains ([59a80de](https://github.com/jm33-m0/emp3r0r/commit/59a80de0bd855b449aba8c549f8924b3f464a49d))
* classify linux telemetry from event data ([fe2acba](https://github.com/jm33-m0/emp3r0r/commit/fe2acba327d169dc3e545294a85db48b30f762ec))
* **codeql:** int conversion ([0ae136a](https://github.com/jm33-m0/emp3r0r/commit/0ae136a2c31dfc18fa7adbb89c751ebe5d54e4ac))
* **coffloader:** preserve binary BOF output ([c328583](https://github.com/jm33-m0/emp3r0r/commit/c328583700de5554e6885a7613edef8c3fcdf7b5))
* crystal-kit specific prompts ([fa3af97](https://github.com/jm33-m0/emp3r0r/commit/fa3af9759d305d43af2faede30050c4701c1e04d))
* data race ([913e986](https://github.com/jm33-m0/emp3r0r/commit/913e9861e4fede983771d71003ce9d7cf293ebe6))
* debugger agent called too often ([8406fcd](https://github.com/jm33-m0/emp3r0r/commit/8406fcdb8a6a11d81ec1dd99a02b8b3e1a948388))
* derive producer agent type from config ([c5b6c6d](https://github.com/jm33-m0/emp3r0r/commit/c5b6c6d98804d87b6db31bd5edbb543edf3215fd))
* **detection:** address codeql int conversion alert ([084dd7d](https://github.com/jm33-m0/emp3r0r/commit/084dd7d8b623fb0116aa2a87bd8d4586ab028061))
* **detection:** bound imports and translate Falco PIDs ([1634641](https://github.com/jm33-m0/emp3r0r/commit/1634641f8f08f042bbca9c70db015f114a596584))
* **detection:** cap PenguinBox dynamic telemetry events ([85a729f](https://github.com/jm33-m0/emp3r0r/commit/85a729f7bd603e099bed2ff46b25ead12a8786d5))
* **detection:** close rebuild, search, and editing gaps ([423ebbf](https://github.com/jm33-m0/emp3r0r/commit/423ebbf42b640a266bafca37952fe71b1dbbd288))
* **detection:** fix Linux mechanisms and host routing ([549e3df](https://github.com/jm33-m0/emp3r0r/commit/549e3dfb6da14ff7c1aa6636529b4798bc72127f))
* **detection:** hydrate labs when resuming loops ([0b71ccb](https://github.com/jm33-m0/emp3r0r/commit/0b71ccbe54b99aa24337f81c25d512fcd42847e2))
* **detection:** name active agent source root to workers ([7633e71](https://github.com/jm33-m0/emp3r0r/commit/7633e71e6802ce91fc0efe9e60ff564d64a7212d))
* **detection:** prioritize EDR verdicts, cache Elastic rules, and localize signatures ([71a5af7](https://github.com/jm33-m0/emp3r0r/commit/71a5af75366181de68d29e312109fdffac626826))
* **detection:** rebuild agent after source edits ([b92da06](https://github.com/jm33-m0/emp3r0r/commit/b92da061c94fa0adc001b5e0ee73db4e9e057562))
* **detection:** track retained loop baselines and blocked EDR outcomes ([1ca365e](https://github.com/jm33-m0/emp3r0r/commit/1ca365e55ea6efb93d02e915fcbb95e9c0f14188))
* don't drop static hygiene fixes ([28b49bc](https://github.com/jm33-m0/emp3r0r/commit/28b49bc4251fe47fb8a92cab882790c06c95300a))
* **dynload:** improve robustness of dynload ([d1ad793](https://github.com/jm33-m0/emp3r0r/commit/d1ad7938c121230a86921665aed40dff531fe606))
* ease model restrictions on high-entropy static finding ([46585bb](https://github.com/jm33-m0/emp3r0r/commit/46585bb4da3d087e910008aade080082ea7bd7dc))
* elastic EDR telemetry parsing ([33c855d](https://github.com/jm33-m0/emp3r0r/commit/33c855d57692de0da469d33225f0033b0365ee2a))
* **evasion,loader_windows:** add scoped worker IPC verification, harden stager/loader bounds, and gate C2 verification tools ([f0b694c](https://github.com/jm33-m0/emp3r0r/commit/f0b694c22e4cb48b059d1c98552217fb3249ee5a))
* **evasion:** add configurable timeouts and caps ([b9c0c13](https://github.com/jm33-m0/emp3r0r/commit/b9c0c13bc2f94e149dda59f22b782859fc06e8da))
* **evasion:** add configurable worker tool budgets ([c472af0](https://github.com/jm33-m0/emp3r0r/commit/c472af0d3a7dabe42352154c13f0da31b0b6eb66))
* **evasion:** add SQL query error hints and thinking options ([a380285](https://github.com/jm33-m0/emp3r0r/commit/a38028513973ca8ade921d3ad2e02535bf608bf6))
* **evasion:** add time budget for planner ([82fda5a](https://github.com/jm33-m0/emp3r0r/commit/82fda5a185dc8bce0ff42cc98283a6fb51c3bd30))
* **evasion:** all ETW/ETW-TI telemetry categoried as noise ([948053c](https://github.com/jm33-m0/emp3r0r/commit/948053ca3788bd08b039e1b5e893e5fa6a42bfcb))
* **evasion:** bound editor's analysis and reset it after a cycle ([d40e4cf](https://github.com/jm33-m0/emp3r0r/commit/d40e4cf7c48f1a743dfc5d83d9c564e159c7535f))
* **evasion:** cycle timeout not respected by the model ([bf51dad](https://github.com/jm33-m0/emp3r0r/commit/bf51dad976a1874a902c2319d6b07d04a84d6a67))
* **evasion:** expose agent generation and producer controls while fixing hanging build commands ([8f310ce](https://github.com/jm33-m0/emp3r0r/commit/8f310ce1da09944e1ebca357b32e2b776b374f7d))
* **evasion:** expose more telemetry to AI ([4146f11](https://github.com/jm33-m0/emp3r0r/commit/4146f11aa75f0231ecf5598f378b2c61e814f27f))
* **evasion:** fail fast on baseline sandbox outages ([109edbd](https://github.com/jm33-m0/emp3r0r/commit/109edbd749d9736cc7b26fa91c2fc501e38dc76e))
* **evasion:** force end cycle after timeout ([d04b0f3](https://github.com/jm33-m0/emp3r0r/commit/d04b0f33751f5db341bc77cbc5fb103e39d42639))
* **evasion:** ignore runtime noise ([e99432b](https://github.com/jm33-m0/emp3r0r/commit/e99432b2b1806d5c94d24b4d9d92515446b51c24))
* **evasion:** improve detection feedback loop ([b976490](https://github.com/jm33-m0/emp3r0r/commit/b976490830ae7460b6af494699287c716fc1e648))
* **evasion:** inspect feedback can end the worker session ([b5a143f](https://github.com/jm33-m0/emp3r0r/commit/b5a143f89c038e85a73410e50d9939da100f4a5d))
* **evasion:** knowledge base usage ([7bb6796](https://github.com/jm33-m0/emp3r0r/commit/7bb67967c9a49373ed7a49d1a7df41c50afaf117))
* **evasion:** log errors in red; edit failure ([2e22e5b](https://github.com/jm33-m0/emp3r0r/commit/2e22e5bac9cb4e49da34e32f5b5499cb6c189909))
* **evasion:** make model progress-aware ([a3053ea](https://github.com/jm33-m0/emp3r0r/commit/a3053ea26cbf259c5e70fbe6130cd2005b03d0b6))
* **evasion:** preserve last executing shellcode during rotation ([52df13e](https://github.com/jm33-m0/emp3r0r/commit/52df13e7b993fe492bc50655bb9df34d2567fb31))
* **evasion:** re-generate agent payload for each cycle ([b73f234](https://github.com/jm33-m0/emp3r0r/commit/b73f234150eb124e8c732b2c9756ac031f94d0b8))
* **evasion:** remove caps and allow users to define their own ([f310007](https://github.com/jm33-m0/emp3r0r/commit/f31000795cc74de2844c0a08751d3716ed73460b))
* **evasion:** remove nonsense guardrails for debugger agent ([953e3e5](https://github.com/jm33-m0/emp3r0r/commit/953e3e50efc6da7d3f76457d49cbea21ffbe8bc3))
* **evasion:** remove nonsense retries ([56de116](https://github.com/jm33-m0/emp3r0r/commit/56de116e60dd5ba59ef8c43698651dee32f19a03))
* **evasion:** remove nonsense tool blocking ([fae853a](https://github.com/jm33-m0/emp3r0r/commit/fae853a8e6228d3ce0757584f33c3809eabc6ac9))
* **evasion:** reuse worker sessions and add provider retries ([d074502](https://github.com/jm33-m0/emp3r0r/commit/d07450285e4845b0642ccfddd35a786a8b8bd791))
* **evasion:** route offline baselines to debugger instead of blocking ([b228a39](https://github.com/jm33-m0/emp3r0r/commit/b228a395edccaae129c0b57107202c24c6cf2969))
* **evasion:** run debugger agent whenever beacon fails ([37c6147](https://github.com/jm33-m0/emp3r0r/commit/37c61470a7a7bf895e3f2ad7945c821fa6df8348))
* **evasion:** share guest SSH parser and normalize source-root paths ([29fe94e](https://github.com/jm33-m0/emp3r0r/commit/29fe94eca0c41b6a9142381c75d36395bcce2460))
* **evasion:** track edit kinds, worker metrics, and cycle errors ([f2b41e8](https://github.com/jm33-m0/emp3r0r/commit/f2b41e85c911ca28d2c6ba718edaf05ea6a21ab1))
* **evasion:** tune detect loop to enable broader exploration and higher efficiency ([652b94e](https://github.com/jm33-m0/emp3r0r/commit/652b94ec4e7cd169bf9119d52317385d6f75bf70))
* **evasion:** verify beacon health after each cycle ([3d6bfcb](https://github.com/jm33-m0/emp3r0r/commit/3d6bfcb7c6cd83eddb43d3810ef16e7e83f5810f))
* **evasion:** wire Crystal Palace PICO producer detection and read-only source roots into detect_loop ([5e76c1d](https://github.com/jm33-m0/emp3r0r/commit/5e76c1d03231ff39062cdd6c89d969bf509d0766))
* **fs:** dispatch Linux fs BOFs as RV32 guests ([69aeac2](https://github.com/jm33-m0/emp3r0r/commit/69aeac2669af25531872d761f453833af0de5fd1))
* **fs:** keep internal commands native and repair COFF loading ([04212d1](https://github.com/jm33-m0/emp3r0r/commit/04212d172258e2ea4bdefec0b028f06f059e21fc))
* **fs:** use raw stat syscalls in Linux BOFs ([4f15d7c](https://github.com/jm33-m0/emp3r0r/commit/4f15d7cec76a3e05aa312c26d165657cf3971398))
* **ftp:** finalize download before disconnecting ([c712b66](https://github.com/jm33-m0/emp3r0r/commit/c712b6600d80596b11ba94f4f7c45250ae6f1a2a))
* **ftp:** prevent traversal/dir clobber in GenerateGetFilePaths and bound FileAllocate ([d693b93](https://github.com/jm33-m0/emp3r0r/commit/d693b9356fa1cdeedfae8d6767789d208e2676ea))
* **ftp:** stream ownership and resource limit ([b8cfc05](https://github.com/jm33-m0/emp3r0r/commit/b8cfc0571ae45f7aeef9431663502895c8de47b7))
* **ftp:** unregister ftp streams when closing them ([c6ac537](https://github.com/jm33-m0/emp3r0r/commit/c6ac53750228261b21f7d77428e31e23ec438ad5))
* gate cycles on design changes and planned mechanism ([3e93cc7](https://github.com/jm33-m0/emp3r0r/commit/3e93cc7e0c4d31c643fd342df17c9b340978cdba))
* gate finding comparisons on analyzer coverage ([5cec756](https://github.com/jm33-m0/emp3r0r/commit/5cec75689f35680372f2f6f6250a5163f10339c2))
* **generate_c:** fix Windows agent generation ([19438b9](https://github.com/jm33-m0/emp3r0r/commit/19438b9ad53f314e2c1478862da103375f779af1))
* **glibc:** configurable glibc version and libdl method ([9732699](https://github.com/jm33-m0/emp3r0r/commit/97326994d92134b5c5249ff9d989edd3b9242857))
* **go agent:** smw build error ([611f189](https://github.com/jm33-m0/emp3r0r/commit/611f1890c1ddcd02aa6de2b929f83a903b3df5dd))
* grade mixed predictions; support file creation in source tool ([38ce6cc](https://github.com/jm33-m0/emp3r0r/commit/38ce6ccdbc63328b3d29522570e340fe0869e87d))
* harden detection build and import paths ([ebf4b0b](https://github.com/jm33-m0/emp3r0r/commit/ebf4b0b4c33ac378a6f307b3c62c53aba9aabc37))
* harden loop memory and reporting ([350f663](https://github.com/jm33-m0/emp3r0r/commit/350f6635fd2bfe0ffa5a8041d770104b4e68597c))
* **http:** improve http profile ([9e3823e](https://github.com/jm33-m0/emp3r0r/commit/9e3823eb4a1bc15299560c45abccc3d900962f40))
* improve logging and store progress in db ([747697d](https://github.com/jm33-m0/emp3r0r/commit/747697db31c73b897c348577d5472b38a3c2c72f))
* improve methodology and KB use ([48a11ef](https://github.com/jm33-m0/emp3r0r/commit/48a11efe0d56349107c4b23abc32c4af1a0e14fd))
* improve readability of `detect_loop` reports ([b14c80e](https://github.com/jm33-m0/emp3r0r/commit/b14c80e2c6788e8d6b3709cf92f6cab9c5463576))
* improve telemetry, knowledge cache, and agent producer selection robustness in detect_loop ([ff8d0e2](https://github.com/jm33-m0/emp3r0r/commit/ff8d0e2eed8c9283f0f65c6782ba0df925549a55))
* in-process `detect_loop` ([7782728](https://github.com/jm33-m0/emp3r0r/commit/7782728b1d3da38d288adeb2548688fcd24b593c))
* include token usage in detect_loop report ([7b0e2b4](https://github.com/jm33-m0/emp3r0r/commit/7b0e2b46dbbe7847a064d3d6b46dd3387bb5a832))
* inject operator prompts to loop ([351bc07](https://github.com/jm33-m0/emp3r0r/commit/351bc072fd78ec6c35e70b1971a4f4f9663b3215))
* int parsing ([ee8b1a2](https://github.com/jm33-m0/emp3r0r/commit/ee8b1a25fc757c469425a3d1cbfb1579cb8e89ce))
* judge the regression gate by region id ([990d086](https://github.com/jm33-m0/emp3r0r/commit/990d0868c03341a07abfb34dac250142f41cb51c))
* **kb:** kb content not read ([88469fd](https://github.com/jm33-m0/emp3r0r/commit/88469fdf021e736c01afd2d9fe9dd044c9e7f01b))
* keep artifact names short ([080e44c](https://github.com/jm33-m0/emp3r0r/commit/080e44c0c2e620e60850cfa81bb2f7aafc4f76c5))
* keep detection loop readme summary high-level ([daa84ab](https://github.com/jm33-m0/emp3r0r/commit/daa84ab473b31a3bd7bb4786b24c8be44e993ce3))
* key reigions by owner and band sampled findings ([f5a4961](https://github.com/jm33-m0/emp3r0r/commit/f5a496162b19f405f3161d33adda1130300abc24))
* **loader:** default to `dllhost.exe` ([b634f4e](https://github.com/jm33-m0/emp3r0r/commit/b634f4e32f54031c2200ea295cd389005b9b93d5))
* **loader:** make `self` a hardened default ([12afc04](https://github.com/jm33-m0/emp3r0r/commit/12afc04dcf1eed933d2a1daad3f38569d3fcf4fc))
* **loader:** no need to resolve `Sleep` ([f62472c](https://github.com/jm33-m0/emp3r0r/commit/f62472ca2e453901bb81c8f824895153f9b23c5e))
* **logging:** beautify model output and reporting ([7a9a948](https://github.com/jm33-m0/emp3r0r/commit/7a9a94825fc2fdf12b117531944b1ba63e17c661))
* **mask:** mask writable ELF images ([fa6e4e3](https://github.com/jm33-m0/emp3r0r/commit/fa6e4e3b77a3b35282feca2130b382260c5ccf1a))
* **mask:** pass syscall args in ABI regs ([c97dcb7](https://github.com/jm33-m0/emp3r0r/commit/c97dcb7ab4bc93ab657c4403f8ba6e95be6e3a74))
* **mask:** refine stager ABI for masking ([3f18584](https://github.com/jm33-m0/emp3r0r/commit/3f185844e53f65fe73c8a1bfdcc1bfbe38ceec65))
* **mask:** skip writable mappings when probing for ELF headers ([9ab242b](https://github.com/jm33-m0/emp3r0r/commit/9ab242b7b7e9718f332691cd66a3f75585f9d232))
* **mcp:** add rotation, verification, and guest SSH to detection_loop ([cec3742](https://github.com/jm33-m0/emp3r0r/commit/cec3742292ed34de229d1acb6055144de8761cfd))
* **mcp:** route Windows ps to the SA tasklist BOF ([acf1ca4](https://github.com/jm33-m0/emp3r0r/commit/acf1ca44ebb21e95da39b6b72dcd363370d1e32c))
* **mcp:** scope detection loop trust and inputs ([5b49a83](https://github.com/jm33-m0/emp3r0r/commit/5b49a83242e691245455a04204d7130e1372f67b))
* **memmod:** be smarter with `dl*` in glibc ([e5d12ea](https://github.com/jm33-m0/emp3r0r/commit/e5d12eabea425ce427100cae07152a695291d604))
* **memmod:** match only module basenames to avoid matching wrong files with the same needle ([815ab9b](https://github.com/jm33-m0/emp3r0r/commit/815ab9b7803146bae4ef2ab970a49cd936ee67af))
* model payloads as beacon stage; budget retries per technique ([ba1f6f8](https://github.com/jm33-m0/emp3r0r/commit/ba1f6f8cffef6192639d2c71297675956fab5172))
* **module:** always refresh payloads ([606aa2e](https://github.com/jm33-m0/emp3r0r/commit/606aa2ea0f9a0388402c46190b56b8bc1ccbc1cd))
* **module:** BOF flags passed to local build command ([6d8c664](https://github.com/jm33-m0/emp3r0r/commit/6d8c664425a44d29ef5eeb86f27179bc237f66df))
* **module:** bound gzip decompression ([2375e8a](https://github.com/jm33-m0/emp3r0r/commit/2375e8aad75b62c74397be3879767d4ef86c5d20))
* **module:** module watcher race ([be4fdaa](https://github.com/jm33-m0/emp3r0r/commit/be4fdaafbc5a22cdbf3db6d19a735963f1d27a7a))
* **module:** modules in the operator-writable workspace takes precedence ([bf0ca1c](https://github.com/jm33-m0/emp3r0r/commit/bf0ca1cbe77522e1059e7a03ce71688b4dffb1c7))
* **module:** report reasons why `get_file` stops ([600d97e](https://github.com/jm33-m0/emp3r0r/commit/600d97e747c6a88df94fa7ae2967f16999becdb6))
* **modules:** avoid shutdown deadlock ([b611970](https://github.com/jm33-m0/emp3r0r/commit/b611970a666d464a03b80525f28128ca61e4eb3f))
* **modules:** never require an internal parameter ([f1431e8](https://github.com/jm33-m0/emp3r0r/commit/f1431e87b58d6c46baa8d43f14a5970c36d7f42b))
* **module:** stale module dependencies across module runs ([2e5184a](https://github.com/jm33-m0/emp3r0r/commit/2e5184ac3089f27782daff2df7e5b82432f4114c))
* **module:** Windows path not handled ([952dc8c](https://github.com/jm33-m0/emp3r0r/commit/952dc8cad90763766c9212f60929f0c786a3de80))
* norma compaction compaction not working with current tools ([43c2749](https://github.com/jm33-m0/emp3r0r/commit/43c274949f10357d0c91a156ae1d4986ce461e72))
* operator security ([d3d623e](https://github.com/jm33-m0/emp3r0r/commit/d3d623e5d40562f51936d17474793c87f3d1528b))
* **operator:** document transport ports and add generate completions ([e3e31f1](https://github.com/jm33-m0/emp3r0r/commit/e3e31f18cd57f00686dabb4420f17aa5c15c98da))
* **operator:** lock operator timeout in multi-operator mode ([4fe9fe5](https://github.com/jm33-m0/emp3r0r/commit/4fe9fe5dea1c4575711fe9689cbd0d7e1bc5f20d))
* **operator:** never purge the C2 workspace in local mode ([fa96c65](https://github.com/jm33-m0/emp3r0r/commit/fa96c651755871025498aeef0615e9d213f8316f))
* **operator:** previous fix didn't work, removing `cleanupConfig` ([0987588](https://github.com/jm33-m0/emp3r0r/commit/0987588a1f01e10ce9554480fcf127d9dab5fbf6))
* **operator:** refresh prompt after cd ([8a37b75](https://github.com/jm33-m0/emp3r0r/commit/8a37b75d3532b19a9e12abf7726734331ba92268))
* **operator:** reuse explicit local workspace config ([4f50d7c](https://github.com/jm33-m0/emp3r0r/commit/4f50d7c0252e4d686e278163d17ab0880b9845b2))
* **operator:** validate stream-claim TTL independently of clock skew ([535ef16](https://github.com/jm33-m0/emp3r0r/commit/535ef16c1cd73c792bc0c617b3efc10a71168751))
* **opsec:** register local-code-edit capability ([8353f8f](https://github.com/jm33-m0/emp3r0r/commit/8353f8fb3a8a5ccc81be8d00ec41f6db63373d50))
* optimize model output rendering and terminal log formatting ([b89d9a2](https://github.com/jm33-m0/emp3r0r/commit/b89d9a2d8efce7d8d82efaf19c2245b655c9a3fe))
* platform-neutral agent-source support in loop ([c7bae25](https://github.com/jm33-m0/emp3r0r/commit/c7bae25257b37392bab351cf43730c5610bc4b7e))
* **race:** agent termination race ([7c2805c](https://github.com/jm33-m0/emp3r0r/commit/7c2805cfcce3104a5d7787b159a5cd97dbeb72e9))
* **race:** local c2 job result deleted prematurely ([3e14c0c](https://github.com/jm33-m0/emp3r0r/commit/3e14c0cfab2dcb6a5d47322713da450ca9fd7a1c))
* reject `memfd` bullshit ([3575503](https://github.com/jm33-m0/emp3r0r/commit/3575503ea9d1677cad0caa6b6f96987c04331368))
* reject instrumentation-changed baselines ([d6e3240](https://github.com/jm33-m0/emp3r0r/commit/d6e3240eda58cc62dc1363f0791b4c0a9941b9dc))
* **relay:** drain queued frames before reporting EOF ([6245d26](https://github.com/jm33-m0/emp3r0r/commit/6245d26b9c28050fb367188c4ad4154270eddae9))
* remove artificial per-mechanism edit cap in detection loop ([3d3213a](https://github.com/jm33-m0/emp3r0r/commit/3d3213afc5c2ed8a237dadc26d0b1a5077961ad0))
* remove stale Crystal-Kit loader tree and harden postex-loader entry and hook handling ([42c69c2](https://github.com/jm33-m0/emp3r0r/commit/42c69c2d93e80fdc7e41f20b5ae8663338b69b1d))
* report errors instead of silently fail when features are not compiled ([94260eb](https://github.com/jm33-m0/emp3r0r/commit/94260eb8e1716aea37a5cfd8661deb3e58eb8b67))
* resume detect loops ([a4fce3e](https://github.com/jm33-m0/emp3r0r/commit/a4fce3eb3a8f480d23ab7ced28bfad717ad07142))
* retain source edits on regression ([4db9895](https://github.com/jm33-m0/emp3r0r/commit/4db9895b3418dc3b315a55eadde301649070faea))
* revert when build fails, stop pointless retry-abort; refine report ([4eac6a2](https://github.com/jm33-m0/emp3r0r/commit/4eac6a2099f6160adac224d6d03e8e94fee0fefc))
* **rvvm:** fix out of bound read and harden rvvm ([9aa7e48](https://github.com/jm33-m0/emp3r0r/commit/9aa7e48eb16ac4a683d7c43b63355569b79984eb))
* **rvvm:** harden syscall gate, descriptors, and entropy ([04cf96c](https://github.com/jm33-m0/emp3r0r/commit/04cf96c2c28cc0d0b1015c7f7b41475c4e39939f))
* **rvvm:** serialize interpreter runs ([b5602ca](https://github.com/jm33-m0/emp3r0r/commit/b5602ca7928595947d0d6ca25b85f5ae7e000a6c))
* **rvvm:** skip 0 length iovecs ([c5dac9c](https://github.com/jm33-m0/emp3r0r/commit/c5dac9c0454b5fc73e62d3c1fcbe46241333c24e))
* **rvvm:** unify non-linux error message ([4a1313e](https://github.com/jm33-m0/emp3r0r/commit/4a1313e41570218fca1eaa240d7349b6acb386cb))
* **server:** data race ([5ae2478](https://github.com/jm33-m0/emp3r0r/commit/5ae2478fb484225d0a48cc5cd310a6fc0cb685c3))
* **shell:** restore shell prompt to display useful info ([74525ed](https://github.com/jm33-m0/emp3r0r/commit/74525eda17951aa58f22704e91892c9c7d139d2d))
* **sleep:** mask every agent mapping ([fdc7774](https://github.com/jm33-m0/emp3r0r/commit/fdc777492bdf5c91521fb19d00f6facc5028dc3d))
* **sleep:** sleep mask should follow existing agent sleep pattern ([04cba19](https://github.com/jm33-m0/emp3r0r/commit/04cba19aa67d4f9cbc23eb1550544e63199581c3))
* **smw:** `UWOP_SAVE_NONVOL` unwind code misparse ([12f7b5f](https://github.com/jm33-m0/emp3r0r/commit/12f7b5f94204482f567ff112bf10900a50b57a6b))
* **socks5:** bind the pivot on loopback and update instructions ([1dee9bc](https://github.com/jm33-m0/emp3r0r/commit/1dee9bcac1e925cc02e9a7c51ab441c4b61b7df1))
* **socks5:** quote proxy_start and dns_query command arguments ([25e88e9](https://github.com/jm33-m0/emp3r0r/commit/25e88e9348cf6dcbe11ed58dca294f31e9bb4e9a))
* **socks5:** wait for the agent on its poll schedule ([10ecc96](https://github.com/jm33-m0/emp3r0r/commit/10ecc96ee5c1240d1cc079f82cc2b3d2330dd52b))
* **socks:** bind to wg interface only ([fb662d9](https://github.com/jm33-m0/emp3r0r/commit/fb662d9eb4128d33c076e74ec4cb5aede6fa9cda))
* **socks:** race in socks pivot ([68df727](https://github.com/jm33-m0/emp3r0r/commit/68df7270eaf97725560d3e3b75decc5d977e17b7))
* **socks:** stream ownership and resource limit ([5a01835](https://github.com/jm33-m0/emp3r0r/commit/5a01835018dae5aebf17ff80ad800e062e01d682))
* split detection and static hygiene objectives ([b98e04b](https://github.com/jm33-m0/emp3r0r/commit/b98e04b9ec93b9c466c6d018a1b193604b48c7c9))
* **stager_linux:** fix payload-host regex and malasada wrapping in e2e tests ([19e8b24](https://github.com/jm33-m0/emp3r0r/commit/19e8b24a14d46e93e189d91080f272bb0c580160))
* **stager_linux:** hide the /proc/self/maps literal ([0adf038](https://github.com/jm33-m0/emp3r0r/commit/0adf038cb42dbd3a77c3edbde786cf2801a12a2c))
* **stager_linux:** validate HTTP 2xx status and UDP sender address ([534751c](https://github.com/jm33-m0/emp3r0r/commit/534751c711eb71359a0390a855acff28e29959b4))
* **stager:** `argv` gets masked and corrupted ([1806f64](https://github.com/jm33-m0/emp3r0r/commit/1806f64e2a460003ab76b8a2d6cd48801ab60002))
* **stager:** build as PIE when format is not PIC ([59ee607](https://github.com/jm33-m0/emp3r0r/commit/59ee6074b883b2a536f7b3da846eaceff2913621))
* **stager:** harden LZSS and native download paths ([fc4a160](https://github.com/jm33-m0/emp3r0r/commit/fc4a1603ac0a05eecff933f690a918112cbb7bb9))
* **stager:** refine defaults to work with ai models ([0f456cd](https://github.com/jm33-m0/emp3r0r/commit/0f456cd7ef86ac9b909ea707959aaa307c23d97b))
* **stager:** rename flags to be more intuitive ([610dabd](https://github.com/jm33-m0/emp3r0r/commit/610dabd51191a55618acfe7103430529384a65d7))
* static hygiene techniques ([089d1a4](https://github.com/jm33-m0/emp3r0r/commit/089d1a45983fdeb6a3b399125d43d17fceae43b3))
* support tuning build and producer options in detection loop ([9603e92](https://github.com/jm33-m0/emp3r0r/commit/9603e929cc1d2aa1c9002bc2c9c9b0db00499868))
* surface static hygiene and defender verdicts ([87a8c52](https://github.com/jm33-m0/emp3r0r/commit/87a8c5245d3888a68ad9182eccc34297ab9aa159))
* **sysinfo:** stop writing os-release on legacy hosts ([f50714d](https://github.com/jm33-m0/emp3r0r/commit/f50714dd6b05316affb0705de49b1361190801e4))
* **test:** tor transport doesn't build in Windows ([e2c189e](https://github.com/jm33-m0/emp3r0r/commit/e2c189e59196daded4b8dec88b52d67c785974b5))
* track static hygiene as a first-class backlog ([910b81b](https://github.com/jm33-m0/emp3r0r/commit/910b81b3f97c8630da129cc5711d78a068718c77))
* treat verdicts as critical ([d9dc61d](https://github.com/jm33-m0/emp3r0r/commit/d9dc61d165645aeb6156f38bc993972d6a614d49))
* **ux:** display module sizes in sane numbers instead of `0.00X MB` ([c73a209](https://github.com/jm33-m0/emp3r0r/commit/c73a209c43fdf9f560578a739516517beb3e9805))
* **ux:** some commands don't show time spent ([2de79a8](https://github.com/jm33-m0/emp3r0r/commit/2de79a83b56984bc6b55617250e4ccd4fd552390))
* validate stager/malasada options and reject MCP .so symlinks ([1065f18](https://github.com/jm33-m0/emp3r0r/commit/1065f18f1d2f4c30b570c9633249e15c45f98079))


### Performance Improvements

* **transport:** stream poll responses and size the rate limits ([bda37f2](https://github.com/jm33-m0/emp3r0r/commit/bda37f2cefc68c00e6e5fa86582ec5d5c73e12d3))

## [5.13.1](https://github.com/jm33-m0/emp3r0r/compare/v5.13.0...v5.13.1) (2026-12-08)


### Bug Fixes

* attribute findings to analyser ([419723f](https://github.com/jm33-m0/emp3r0r/commit/419723f0990223a24e1cda5892f337d749a3bd3e))
* int parsing ([08a8bd0](https://github.com/jm33-m0/emp3r0r/commit/08a8bd0a1f6be2249d1753466df51c51e05a355e))
* key reigions by owner and band sampled findings ([da5541c](https://github.com/jm33-m0/emp3r0r/commit/da5541c0e7264587a9793b7ab5f770ccfb59f9ef))
* **loader:** make `self` a hardened default ([f7aa511](https://github.com/jm33-m0/emp3r0r/commit/f7aa511aeabe7841fed8aaabdb15cd9725b3ae29))
* model payloads as beacon stage; budget retries per technique ([f34ddd7](https://github.com/jm33-m0/emp3r0r/commit/f34ddd7331abf69bb76fdbc58218e8090da0e653))

## [5.13.0](https://github.com/jm33-m0/emp3r0r/compare/v5.12.3...v5.13.0) (2026-12-07)


### Features

* **builder:** support platform-split C agent ([ffd30f3](https://github.com/jm33-m0/emp3r0r/commit/ffd30f37bd9da63a0ba3fc5ba871df10563c15cc))
* **c_agent:** add modular Windows stack-spoofing providers ([dace8cb](https://github.com/jm33-m0/emp3r0r/commit/dace8cb7e972fc13f8f3bd76ae0b70c37b11e7c6))
* **c_agent:** add Windows DLL format ([52688b1](https://github.com/jm33-m0/emp3r0r/commit/52688b1b02838eb528b28f99a19af8bda88305af))
* **c_agent:** add Windows hosted backend ([89c2f08](https://github.com/jm33-m0/emp3r0r/commit/89c2f081a310c7d158ba33d4102ace77295443af))
* **c_agent:** cache module payloads in memfs ([2c6dedb](https://github.com/jm33-m0/emp3r0r/commit/2c6dedb27fa75b0d479f2ed37e5187e1273c6dde))
* **c_agent:** complete native Windows backend and coverage ([dfc7c4a](https://github.com/jm33-m0/emp3r0r/commit/dfc7c4afca747b21b22834b2afe3318cbb0335ab))
* **c_agent:** export main for c-shared producers ([cd74cec](https://github.com/jm33-m0/emp3r0r/commit/cd74cecc251003c6f8a7797b6a9a3ae18e7d5b91))
* **c_agent:** use native WinHTTP on Windows ([8598c9d](https://github.com/jm33-m0/emp3r0r/commit/8598c9d4094223c6bba5b35520097b4818becc1d))
* **cc:** route filesystem commands to Go or C BOFs ([a1c3870](https://github.com/jm33-m0/emp3r0r/commit/a1c387008515fa06cd0f08bccb8c55076a9b8b90))
* **exec:** move command execution into exec BOF ([503e4d6](https://github.com/jm33-m0/emp3r0r/commit/503e4d6aa15a628811ce2e5c691f2135f8705b37))
* **modules:** add filesystem BOF collection ([cc100d0](https://github.com/jm33-m0/emp3r0r/commit/cc100d0aa7be5091cba11171207bf741354e3fea))
* **operator:** make agent list columns dynamic ([c50e242](https://github.com/jm33-m0/emp3r0r/commit/c50e2420fd529439759ca37f9efa4bfe719d5ace))


### Bug Fixes

* `exec` is not supported by rvvm, reject ([70211bc](https://github.com/jm33-m0/emp3r0r/commit/70211bcdcd9f0722e31d01cb6f31894aa00bb167))
* **c_agent:** add missing syscalls for rvvm ([f90eb8f](https://github.com/jm33-m0/emp3r0r/commit/f90eb8f29e1aacf2604d54d8f4557c84f5e1af45))
* **c_agent:** bound formatted output and use the Windows CRT formatter ([7a41ae9](https://github.com/jm33-m0/emp3r0r/commit/7a41ae9321c81e176799c94795185463db6b4ab4))
* **c_agent:** bound module workers and harden identity contexts ([18ecc70](https://github.com/jm33-m0/emp3r0r/commit/18ecc7043cf90b2889d1b7812b0b2e7758c68e8e))
* **c_agent:** bound permission and config buffers, map RX segments readable ([0bb0044](https://github.com/jm33-m0/emp3r0r/commit/0bb00442ac07cc4e344e76ef2ae364b92926824c))
* **c_agent:** enter Nt stubs at their syscall instruction ([9b903be](https://github.com/jm33-m0/emp3r0r/commit/9b903beb4dc79af453454926815512b4e93486b5))
* **c_agent:** openssl agent crashes on exit ([a364ab8](https://github.com/jm33-m0/emp3r0r/commit/a364ab8963c4c7bf5d9c277c6fc09aa918074fd1))
* **c_agent:** resolve WinHTTP at runtime ([02dda5e](https://github.com/jm33-m0/emp3r0r/commit/02dda5eb1360adce7468dcaae392aa9501fe0103))
* **c_agent:** stream operator file downloads ([8fabe0b](https://github.com/jm33-m0/emp3r0r/commit/8fabe0bfebbd776c202285df5d20ea3690e4d151))
* **coffloader:** preserve binary BOF output ([891c30b](https://github.com/jm33-m0/emp3r0r/commit/891c30bc22da3ad1fb75884dd3d5ccef7d463c5d))
* **fs:** dispatch Linux fs BOFs as RV32 guests ([0b3c437](https://github.com/jm33-m0/emp3r0r/commit/0b3c437d29357efab1722f0f875d014b741712ab))
* **fs:** keep internal commands native and repair COFF loading ([40721d8](https://github.com/jm33-m0/emp3r0r/commit/40721d829f3e120f9cae576a041a5aafd61cbff3))
* **fs:** use raw stat syscalls in Linux BOFs ([c1ed9f1](https://github.com/jm33-m0/emp3r0r/commit/c1ed9f114b33d181791ccf66a621dc6e84dec399))
* **generate_c:** fix Windows agent generation ([2580437](https://github.com/jm33-m0/emp3r0r/commit/2580437a80f001f65c57958299ac6d6fc204698b))
* **go agent:** smw build error ([94b5e0a](https://github.com/jm33-m0/emp3r0r/commit/94b5e0aface65afa8444c10e721290bafc6418fc))
* **mcp:** route Windows ps to the SA tasklist BOF ([3a9ea5d](https://github.com/jm33-m0/emp3r0r/commit/3a9ea5d1341b4947c3a4e73874c7a1b4c00702b7))
* **operator:** refresh prompt after cd ([0265a66](https://github.com/jm33-m0/emp3r0r/commit/0265a666cbeef8cdec3cf8a260e8c4a1708538bc))
* **stager_linux:** hide the /proc/self/maps literal ([79509c1](https://github.com/jm33-m0/emp3r0r/commit/79509c18cb6ad513611c8612e334056c72dad890))
* **sysinfo:** stop writing os-release on legacy hosts ([154b12f](https://github.com/jm33-m0/emp3r0r/commit/154b12ff4cd578232bc137b792bc01b3953ee4c8))

## [5.12.3](https://github.com/jm33-m0/emp3r0r/compare/v5.12.2...v5.12.3) (2026-11-24)


### Bug Fixes

* **agent:** expose Go build tags to generate and detection ([4e5e0d0](https://github.com/jm33-m0/emp3r0r/commit/4e5e0d0fa2fa129483b462149f6d02d68fb44168))
* **agent:** expose loop tags over MCP and tidy generate ([9011fd6](https://github.com/jm33-m0/emp3r0r/commit/9011fd604bbc6bed6974df8dbf58d5df8ac23651))
* **detection:** close rebuild, search, and editing gaps ([4931df3](https://github.com/jm33-m0/emp3r0r/commit/4931df31789eab73333290d6d3453b2484b71391))
* **detection:** rebuild agent after source edits ([3f53309](https://github.com/jm33-m0/emp3r0r/commit/3f5330985b35bc877b7d41326308778875b4406c))

## [5.12.2](https://github.com/jm33-m0/emp3r0r/compare/v5.12.1...v5.12.2) (2026-11-24)


### Bug Fixes

* add malasada stage0 source for model to edit ([de7b980](https://github.com/jm33-m0/emp3r0r/commit/de7b980f1780cebfd43ef92c6943c71a40a9b560))
* classify linux telemetry from event data ([0bec82a](https://github.com/jm33-m0/emp3r0r/commit/0bec82ab7c934622fc9c73c35a3758b31092fc80))
* grade mixed predictions; support file creation in source tool ([20199d1](https://github.com/jm33-m0/emp3r0r/commit/20199d1c40e4d5a8f592bb3df3a1a3d7a38260c9))
* inject operator prompts to loop ([8d9f6d5](https://github.com/jm33-m0/emp3r0r/commit/8d9f6d5d0bb2a8f5de39754016c1a07fed6351e5))
* reject `memfd` bullshit ([1b4efde](https://github.com/jm33-m0/emp3r0r/commit/1b4efde83773feeddb2b8eb5d00fb162ddb43846))

## [5.12.1](https://github.com/jm33-m0/emp3r0r/compare/v5.12.0...v5.12.1) (2026-11-22)


### Bug Fixes

* **detection:** address codeql int conversion alert ([c03fa56](https://github.com/jm33-m0/emp3r0r/commit/c03fa56dd5fd4ac0bdb85d6b1c3ce3057e6ee554))
* improve readability of `detect_loop` reports ([d4150ff](https://github.com/jm33-m0/emp3r0r/commit/d4150ff25c71b6576cdf9cf59a68ced39b756977))
* **socks:** race in socks pivot ([cf2008a](https://github.com/jm33-m0/emp3r0r/commit/cf2008a8f109aaca5c507dda0670c0e532cfe6fa))
* treat verdicts as critical ([6fd2073](https://github.com/jm33-m0/emp3r0r/commit/6fd2073f41e8cbce74fbc91d4fe3add5070bd883))

## [5.12.0](https://github.com/jm33-m0/emp3r0r/compare/v5.11.0...v5.12.0) (2026-11-22)


### Features

* **agent:** build Go payloads on demand from shipped source ([5de8ca7](https://github.com/jm33-m0/emp3r0r/commit/5de8ca775f720a26f175d1deb9d36b6d9ba9de2c))
* **detection:** add Linux glibc and container host guidance ([f00d372](https://github.com/jm33-m0/emp3r0r/commit/f00d372f5b519746a4e79a5095399b4e534fe798))
* **detection:** coexist platform labs and name loop windows ([6321b77](https://github.com/jm33-m0/emp3r0r/commit/6321b77481683a4b9ec4d33971035d5adeb55d2e))
* **detection:** expose Go agent source to loop workers ([12613b9](https://github.com/jm33-m0/emp3r0r/commit/12613b96c75313249351398623f396e951e8fee1))
* **detection:** run Linux payloads in PenguinBox ([65f89b0](https://github.com/jm33-m0/emp3r0r/commit/65f89b0f09cb4d4e09cfbdb9229856a0b280d8de))
* **detection:** standardize lab telemetry and defaults ([e56a30b](https://github.com/jm33-m0/emp3r0r/commit/e56a30b70608ab33122db96ae178943ea32c8353))
* **malasada:** ship editable Linux shellcode producer ([648952b](https://github.com/jm33-m0/emp3r0r/commit/648952bfd094ae30fef074e5b6c45dc62c44f94a))


### Bug Fixes

* **builder:** filter credentials from C agent build env ([d5c6673](https://github.com/jm33-m0/emp3r0r/commit/d5c6673ca8d1bacb9c2e65f8d13c18f78220cd0f))
* **build:** keep magic string out of agent build argv ([fa941e5](https://github.com/jm33-m0/emp3r0r/commit/fa941e587cae356b8f40cc298da901ee561d5d3b))
* **build:** package garble as a file ([8d96c70](https://github.com/jm33-m0/emp3r0r/commit/8d96c7000a37d1bc263022c84e0c85056174b37b))
* **build:** validate payload magic string and skip persist ([572e01f](https://github.com/jm33-m0/emp3r0r/commit/572e01f5f2bc98f855c3f6dfca52262e538d4b77))
* **detection:** bound imports and translate Falco PIDs ([599c7b0](https://github.com/jm33-m0/emp3r0r/commit/599c7b03d667edefeeb26efe69b003f4766d6bad))
* **detection:** cap PenguinBox dynamic telemetry events ([9d1c944](https://github.com/jm33-m0/emp3r0r/commit/9d1c9444a04ccc30f92832a6e529fbfddffbc99e))
* **detection:** fix Linux mechanisms and host routing ([f5c2081](https://github.com/jm33-m0/emp3r0r/commit/f5c20810ea0e4e8c9794ed7d8b7c0e7fef50f6aa))
* **detection:** hydrate labs when resuming loops ([3f9c03c](https://github.com/jm33-m0/emp3r0r/commit/3f9c03cc430c1c6f09ace952aa0157f04e87891d))
* **detection:** name active agent source root to workers ([91fb3b4](https://github.com/jm33-m0/emp3r0r/commit/91fb3b46463e57baf52d5ce53e1ea3fd99ae025d))
* harden detection build and import paths ([d14b47d](https://github.com/jm33-m0/emp3r0r/commit/d14b47d5804c8ca493bcbf55e47570877b1a4430))
* **mcp:** scope detection loop trust and inputs ([9912963](https://github.com/jm33-m0/emp3r0r/commit/99129636368e65270f8cb2c369272e34d01de04f))
* **operator:** reuse explicit local workspace config ([74c3785](https://github.com/jm33-m0/emp3r0r/commit/74c3785440c6db01eb56a526696f57f2f6bb0016))
* platform-neutral agent-source support in loop ([dec2fd4](https://github.com/jm33-m0/emp3r0r/commit/dec2fd4a53dfc7cb12774f3650c64437c1a08c99))
* **stager_linux:** fix payload-host regex and malasada wrapping in e2e tests ([f616e45](https://github.com/jm33-m0/emp3r0r/commit/f616e45dea50dcdd96c21125135dbcec90174b90))
* validate stager/malasada options and reject MCP .so symlinks ([15665fa](https://github.com/jm33-m0/emp3r0r/commit/15665fa3a1fabfe6e2485d630ec268b6d91e4fc8))

## [5.11.0](https://github.com/jm33-m0/emp3r0r/compare/v5.10.4...v5.11.0) (2026-11-20)


### Features

* retain verified cycles and record loop ([9fa4c0c](https://github.com/jm33-m0/emp3r0r/commit/9fa4c0c0c7df370e405c3b4a78678093284e9fc9))


### Bug Fixes

* `producer-swap` causing failed cycle ([a4a0070](https://github.com/jm33-m0/emp3r0r/commit/a4a007097f3ec37b99cc1ded76c29bb8410bd626))
* attribute litterbox uploads and surface rededr behavior ([ffcc451](https://github.com/jm33-m0/emp3r0r/commit/ffcc451483dcc583dcf39399312bbbc3793a6844))
* bound artifact pruning; fix baseline test ([83cc168](https://github.com/jm33-m0/emp3r0r/commit/83cc1689722f8b99f2d158b1732c9842f72ddb58))
* don't drop static hygiene fixes ([1afc4b4](https://github.com/jm33-m0/emp3r0r/commit/1afc4b439b140536f04e37087686e2c6ae9566fb))
* gate cycles on design changes and planned mechanism ([26925e0](https://github.com/jm33-m0/emp3r0r/commit/26925e0a3ee52bc74317524b68fb69a6602e602e))
* gate finding comparisons on analyzer coverage ([0dcfc59](https://github.com/jm33-m0/emp3r0r/commit/0dcfc5993f627af837647179b1320708e6e735fe))
* harden loop memory and reporting ([4f63080](https://github.com/jm33-m0/emp3r0r/commit/4f630803593a24ad4bed6d4fba5d2a0c0c28cbfd))
* keep artifact names short ([f51c6aa](https://github.com/jm33-m0/emp3r0r/commit/f51c6aa83ed4257659c6bd49f32f7be8fe2d4097))
* keep detection loop readme summary high-level ([fb3b7c1](https://github.com/jm33-m0/emp3r0r/commit/fb3b7c1e3214c81328fb5a6d259df8ad98fe3f52))
* retain source edits on regression ([f2550b2](https://github.com/jm33-m0/emp3r0r/commit/f2550b26e30479f1013f23efe85c3909034806ee))
* split detection and static hygiene objectives ([e08b599](https://github.com/jm33-m0/emp3r0r/commit/e08b599240d560b29d82c9404ce0ed753c3a241a))
* static hygiene techniques ([8efbcf2](https://github.com/jm33-m0/emp3r0r/commit/8efbcf27933ea7446c9c633e49b366f2aa7d6170))
* support tuning build and producer options in detection loop ([5909c0c](https://github.com/jm33-m0/emp3r0r/commit/5909c0c88a4e1d5c5b4e29ad0c16a715f8030a4f))
* surface static hygiene and defender verdicts ([e65475c](https://github.com/jm33-m0/emp3r0r/commit/e65475c55c19cec705fe7c918ea9176dbd3a8f4b))
* track static hygiene as a first-class backlog ([ca0a21f](https://github.com/jm33-m0/emp3r0r/commit/ca0a21f0d4519d3cd47f75ccc218b9399980c868))

## [5.10.4](https://github.com/jm33-m0/emp3r0r/compare/v5.10.3...v5.10.4) (2026-11-19)


### Bug Fixes

* accept a live check-in as final payload health ([f84e37d](https://github.com/jm33-m0/emp3r0r/commit/f84e37d779f715b86d4e190c7069b1d3acad6cb0))
* attribute dynamic regions and gate medium finding ([4492354](https://github.com/jm33-m0/emp3r0r/commit/4492354d37d034b0074c9d885fe0f19f445241ce))
* crystal-kit specific prompts ([771b7db](https://github.com/jm33-m0/emp3r0r/commit/771b7dbbe3da1504b7c6e98bd33120e7176d8f63))
* derive producer agent type from config ([98b8fd6](https://github.com/jm33-m0/emp3r0r/commit/98b8fd67c1efa9850655139edc36422a7810ab53))
* ease model restrictions on high-entropy static finding ([f6fb7f7](https://github.com/jm33-m0/emp3r0r/commit/f6fb7f77d70bb44f3e7c9d16d32046fd90db6cde))
* improve methodology and KB use ([017dd86](https://github.com/jm33-m0/emp3r0r/commit/017dd864e377c02080dc2586e643ef24937ed788))
* reject instrumentation-changed baselines ([5274dc2](https://github.com/jm33-m0/emp3r0r/commit/5274dc27f3f4b602aa5d822bcbf56cebb7754f36))
* resume detect loops ([7eef3e8](https://github.com/jm33-m0/emp3r0r/commit/7eef3e8cb277e48412acecf1a9c10f3d5581cea8))
* revert when build fails, stop pointless retry-abort; refine report ([b5e17ec](https://github.com/jm33-m0/emp3r0r/commit/b5e17ecb40b99f6fc5570cc17e18b6f7e7b833c3))

## [5.10.3](https://github.com/jm33-m0/emp3r0r/compare/v5.10.2...v5.10.3) (2026-11-18)


### Bug Fixes

* AI slop alters C2 address during loop for unknown reason ([7b51cf1](https://github.com/jm33-m0/emp3r0r/commit/7b51cf18ab4ba4c20e2f8878928e2aeb1ac4cbac))
* auto-resolve shellcode producer dir ([0e99b87](https://github.com/jm33-m0/emp3r0r/commit/0e99b878f7cbc2b2dd58c442020ef7254e43aaa3))
* avoid SSE2 ([e1af84f](https://github.com/jm33-m0/emp3r0r/commit/e1af84f4b290467624fe965338b5ad18169d842d))
* debugger agent called too often ([77ff98d](https://github.com/jm33-m0/emp3r0r/commit/77ff98df618e9e93e841ed00c1f3e66b5cf97da9))
* include token usage in detect_loop report ([ef0082f](https://github.com/jm33-m0/emp3r0r/commit/ef0082fb146f11af4dc03a880138ed6c050aa806))
* norma compaction compaction not working with current tools ([39189e0](https://github.com/jm33-m0/emp3r0r/commit/39189e0a76a6172dc2878fec431dc014bb68aff4))

## [5.10.2](https://github.com/jm33-m0/emp3r0r/compare/v5.10.1...v5.10.2) (2026-11-17)


### Bug Fixes

* **ai:** remove tool-call budget wording from agent prompts ([a6e98d4](https://github.com/jm33-m0/emp3r0r/commit/a6e98d4167518379d958578bcb059c8d36c504ed))

## [5.10.1](https://github.com/jm33-m0/emp3r0r/compare/v5.10.0...v5.10.1) (2026-11-17)


### Bug Fixes

* **evasion:** add configurable worker tool budgets ([2dcabe8](https://github.com/jm33-m0/emp3r0r/commit/2dcabe86351b64cc9bea897195ccab78f2ab9146))
* **evasion:** add SQL query error hints and thinking options ([ff321a9](https://github.com/jm33-m0/emp3r0r/commit/ff321a925aa0854091e9f1953405095ca6b1ca0e))
* **evasion:** fail fast on baseline sandbox outages ([cb61141](https://github.com/jm33-m0/emp3r0r/commit/cb611415285167d69e01159a0e15eeeda3f5aa98))
* **evasion:** preserve last executing shellcode during rotation ([90c2f1d](https://github.com/jm33-m0/emp3r0r/commit/90c2f1d1d5611b1bfa1b549fd79e88cd4635496e))
* **evasion:** reuse worker sessions and add provider retries ([5df0bd1](https://github.com/jm33-m0/emp3r0r/commit/5df0bd1248d977c3d52ff2e92586c80b26402069))
* **evasion:** route offline baselines to debugger instead of blocking ([8d85c0e](https://github.com/jm33-m0/emp3r0r/commit/8d85c0e488e99e4f2aed55d02eefe0a48df369e1))
* **evasion:** share guest SSH parser and normalize source-root paths ([663f0ab](https://github.com/jm33-m0/emp3r0r/commit/663f0abf8afe05ff700f050b8b1be0d82dacc69b))
* **evasion:** track edit kinds, worker metrics, and cycle errors ([bee3599](https://github.com/jm33-m0/emp3r0r/commit/bee35995632c67fb01979b90a15a2ed4dc4dcf64))
* **mcp:** add rotation, verification, and guest SSH to detection_loop ([df88b9d](https://github.com/jm33-m0/emp3r0r/commit/df88b9da6d338be0e7660ce3fc6f95a5422deb30))
* **opsec:** register local-code-edit capability ([cb67f99](https://github.com/jm33-m0/emp3r0r/commit/cb67f9940eb62c63b02051af50d02add80dc9bf8))

## [5.10.0](https://github.com/jm33-m0/emp3r0r/compare/v5.9.1...v5.10.0) (2026-11-17)


### Features

* **evasion:** add git version control ([9038dc2](https://github.com/jm33-m0/emp3r0r/commit/9038dc29c6d1c40663d20c9077ca80c893484236))
* **evasion:** initial implementation of subagents in the loop ([f56fb15](https://github.com/jm33-m0/emp3r0r/commit/f56fb15aaddde374cebcbe109502c0f2d1bacca3))


### Bug Fixes

* **evasion:** add time budget for planner ([6622868](https://github.com/jm33-m0/emp3r0r/commit/662286855488b76c6b10a58a9c11515f4f88ab96))
* **evasion:** bound editor's analysis and reset it after a cycle ([9b6b849](https://github.com/jm33-m0/emp3r0r/commit/9b6b8497467c28c3f3be275f7dcc86ce22d1eed4))
* **evasion:** inspect feedback can end the worker session ([fe71094](https://github.com/jm33-m0/emp3r0r/commit/fe710944bd8aa2666da96ded7d4f75e15634d8d1))
* **evasion:** remove nonsense guardrails for debugger agent ([a791c42](https://github.com/jm33-m0/emp3r0r/commit/a791c42b9923db05317874195425c07552ffda5f))
* **evasion:** run debugger agent whenever beacon fails ([55fb2b2](https://github.com/jm33-m0/emp3r0r/commit/55fb2b28e4d179d8beb7f7265c9652a7dccbeefa))

## [5.9.1](https://github.com/jm33-m0/emp3r0r/compare/v5.9.0...v5.9.1) (2026-11-16)


### Bug Fixes

* **evasion:** add configurable timeouts and caps ([61fb224](https://github.com/jm33-m0/emp3r0r/commit/61fb224ad16f14d385044bb41eea27753a1634c1))
* **evasion:** all ETW/ETW-TI telemetry categoried as noise ([829c4e0](https://github.com/jm33-m0/emp3r0r/commit/829c4e0041df110358dc2cd306128837105d8c7e))
* **evasion:** cycle timeout not respected by the model ([7265b5b](https://github.com/jm33-m0/emp3r0r/commit/7265b5b8c5c92f8805dd95cfb2c4c3ad6a7bd640))
* **evasion:** force end cycle after timeout ([97ee178](https://github.com/jm33-m0/emp3r0r/commit/97ee178cdc62e8c7cd89bdfabf19da93b75acf9e))
* **evasion:** ignore runtime noise ([fb309df](https://github.com/jm33-m0/emp3r0r/commit/fb309df63c6896c323ec515ecf89c20336b187cb))
* **evasion:** log errors in red; edit failure ([de87f30](https://github.com/jm33-m0/emp3r0r/commit/de87f3066e13ceda236112d43578ba78d3ccc662))
* **evasion:** make model progress-aware ([88e6602](https://github.com/jm33-m0/emp3r0r/commit/88e6602f6c1c76f22b43f601648cdc21c2d03c1d))
* **evasion:** re-generate agent payload for each cycle ([39380d2](https://github.com/jm33-m0/emp3r0r/commit/39380d2c541c11e6e56acc9fbedb4b3e74c19ac3))
* **evasion:** remove caps and allow users to define their own ([06235a3](https://github.com/jm33-m0/emp3r0r/commit/06235a36231b173718c72d298c7d9d52219ce92a))
* **evasion:** remove nonsense retries ([ce0d9f2](https://github.com/jm33-m0/emp3r0r/commit/ce0d9f2a6911132b682e9c6b640df0d654eff4e6))
* **evasion:** remove nonsense tool blocking ([1fa24a5](https://github.com/jm33-m0/emp3r0r/commit/1fa24a5e8b54940eae463a27151393b7918e09db))
* **evasion:** verify beacon health after each cycle ([9b8220a](https://github.com/jm33-m0/emp3r0r/commit/9b8220a900775b2849d3982d63980bdd62fbed7d))
* improve logging and store progress in db ([57402e7](https://github.com/jm33-m0/emp3r0r/commit/57402e76a3bb9a3b3738cfaced04fd54eeea060b))
* in-process `detect_loop` ([3b75901](https://github.com/jm33-m0/emp3r0r/commit/3b7590144672545cc55bdfc290f1dfa2acd0b936))
* **kb:** kb content not read ([8f0525f](https://github.com/jm33-m0/emp3r0r/commit/8f0525fbac2f0c97e041c36d31e62fd401d4e9d7))

## [5.9.0](https://github.com/jm33-m0/emp3r0r/compare/v5.8.2...v5.9.0) (2026-11-15)


### Features

* enhance detect feedback loop ([909ec7e](https://github.com/jm33-m0/emp3r0r/commit/909ec7e6d10e917d35df768ed695d743af1a47fc))
* **evasion:** add knowledge base to `detect_loop` ([23a5190](https://github.com/jm33-m0/emp3r0r/commit/23a5190a05574eb6cae2db40f59e115a397b0b16))
* initial implementation of a detection feedback loop for AI-powered evasion ([378de80](https://github.com/jm33-m0/emp3r0r/commit/378de80abd34475ac0aab9781b2cd9a97b89e4aa))
* **module:** add donut source for `detect_loop` ([47041ca](https://github.com/jm33-m0/emp3r0r/commit/47041ca997f56264a724f7a64c490a03af498788))


### Bug Fixes

* **evasion,loader_windows:** add scoped worker IPC verification, harden stager/loader bounds, and gate C2 verification tools ([9cb4d3d](https://github.com/jm33-m0/emp3r0r/commit/9cb4d3dd4266cc42ec07fb5b270f8aeaf199b219))
* **evasion:** expose agent generation and producer controls while fixing hanging build commands ([8159dfb](https://github.com/jm33-m0/emp3r0r/commit/8159dfb11fb621dd63710d849ad7d89ada31acc9))
* **evasion:** expose more telemetry to AI ([030dac3](https://github.com/jm33-m0/emp3r0r/commit/030dac3b09ddc994711c194ac2fb89c7a1f7a854))
* **evasion:** improve detection feedback loop ([0fcb196](https://github.com/jm33-m0/emp3r0r/commit/0fcb1968c1142cba466a73438434b1e2541a5a2f))
* **evasion:** knowledge base usage ([bb3691f](https://github.com/jm33-m0/emp3r0r/commit/bb3691f8010c8d219ba6e99c3a06637b2bb09af9))
* **evasion:** tune detect loop to enable broader exploration and higher efficiency ([fc42424](https://github.com/jm33-m0/emp3r0r/commit/fc4242430807acf7dde89acd198020e3627afa99))
* **evasion:** wire Crystal Palace PICO producer detection and read-only source roots into detect_loop ([518b446](https://github.com/jm33-m0/emp3r0r/commit/518b4461fcd6ce9d9215d4784258b21688e9643e))
* improve telemetry, knowledge cache, and agent producer selection robustness in detect_loop ([badd254](https://github.com/jm33-m0/emp3r0r/commit/badd2540401793418d4f6c3e7d24244537f3d996))
* **loader:** default to `dllhost.exe` ([670ae96](https://github.com/jm33-m0/emp3r0r/commit/670ae9664e3e498f716e4ae77411464570622eda))
* **loader:** no need to resolve `Sleep` ([8da3ca2](https://github.com/jm33-m0/emp3r0r/commit/8da3ca2a6653b29ea04f7b76d3e8df99db8d8fca))
* **logging:** beautify model output and reporting ([700b8ab](https://github.com/jm33-m0/emp3r0r/commit/700b8ab99bc46514c874e765bb0685ddba40a1c5))
* optimize model output rendering and terminal log formatting ([4080e41](https://github.com/jm33-m0/emp3r0r/commit/4080e419deb426d4eae51895193b553129d5fa2b))
* remove artificial per-mechanism edit cap in detection loop ([b974ecc](https://github.com/jm33-m0/emp3r0r/commit/b974ecc24e56b87665326990cd5a5298365a1691))
* remove stale Crystal-Kit loader tree and harden postex-loader entry and hook handling ([f66b8f9](https://github.com/jm33-m0/emp3r0r/commit/f66b8f9ea5a021f8da8a5180068756634ab15145))
* **rvvm:** fix out of bound read and harden rvvm ([49f9ef2](https://github.com/jm33-m0/emp3r0r/commit/49f9ef24e2eac82b05267d754b89317d0a7e8a73))

## [5.8.2](https://github.com/jm33-m0/emp3r0r/compare/v5.8.1...v5.8.2) (2026-11-12)


### Bug Fixes

* **ai:** consolidate module/tool help ([a994122](https://github.com/jm33-m0/emp3r0r/commit/a9941229aa0207e6ca2ce0cb92be2d6e0a98bde3))
* **ai:** optimize module workflows ([bf4aa5f](https://github.com/jm33-m0/emp3r0r/commit/bf4aa5fd73bb1933f3ab8d13bcfc2fe55ea4ebf3))
* **ai:** remove `ask` and consolidate everything into mcp ([f2d6d19](https://github.com/jm33-m0/emp3r0r/commit/f2d6d19d4330e56956504e12e01a5d452910b98a))

## [5.8.1](https://github.com/jm33-m0/emp3r0r/compare/v5.8.0...v5.8.1) (2026-11-10)


### Bug Fixes

* **ai:** refine mcp instructions ([277179c](https://github.com/jm33-m0/emp3r0r/commit/277179c44d33f8265ea620ea77b25bbf3edb9658))
* **ai:** refine operator skills to improve agent efficiency ([2415373](https://github.com/jm33-m0/emp3r0r/commit/2415373bbcb87a414c435bd2647c07ed122a7e39))
* **ai:** screen mcp actions ([754ab1a](https://github.com/jm33-m0/emp3r0r/commit/754ab1a3dd3ac59a2401c202fbf785b5c4572696))
* **ai:** tell ai how to use `generate` ([abac4bf](https://github.com/jm33-m0/emp3r0r/commit/abac4bff7a62120544ac47f47c2536aa8aa61896))
* **ai:** tell ai how to use local modules ([762ed58](https://github.com/jm33-m0/emp3r0r/commit/762ed5841a6c31bafbdfb338de414172f91d493d))
* **stager:** refine defaults to work with ai models ([60ad053](https://github.com/jm33-m0/emp3r0r/commit/60ad053e567a8fb8c296c2b4e1fbddbefdb1b459))

## [5.8.0](https://github.com/jm33-m0/emp3r0r/compare/v5.7.2...v5.8.0) (2026-11-08)


### Features

* **ai:** add MCP to emp3r0r ([36a272b](https://github.com/jm33-m0/emp3r0r/commit/36a272b072c83a6f1d3964cbb2d6d0fa71bd8078))
* **ai:** integrate basic `ask` AI chatbot and OPSEC rules ([d61657b](https://github.com/jm33-m0/emp3r0r/commit/d61657b3dd5c948acc874acdd28046732d52d56a))
* **module:** add programmatic module dispatch, OPSEC metadata, and job ID tracking ([af88155](https://github.com/jm33-m0/emp3r0r/commit/af88155e8a379149a850ada2c6e816fe659c0ecf))


### Bug Fixes

* **ai:** remove confusing MCP rules ([3c243e8](https://github.com/jm33-m0/emp3r0r/commit/3c243e82f47f2490e4e5ba379908aee441e06f5d))
* **bof:** build without instrumentation ([c7351ae](https://github.com/jm33-m0/emp3r0r/commit/c7351aef080bcc299740dfeb45cb04054d86dc11))
* **bof:** return meaningful errors ([f6ec166](https://github.com/jm33-m0/emp3r0r/commit/f6ec16651a392ad3556646ce7f7fe931ac7b98ae))
* **c_agent:** harden key bounds ([a811003](https://github.com/jm33-m0/emp3r0r/commit/a811003d659d72cac034d6666156ca557cee7f69))
* **codeql:** int conversion ([e3edde5](https://github.com/jm33-m0/emp3r0r/commit/e3edde5656776a9209dfa136ec81ab2382b1b8ca))
* **race:** local c2 job result deleted prematurely ([962f00d](https://github.com/jm33-m0/emp3r0r/commit/962f00daf02aabe87a9d087bb45985f030227683))

## [5.7.2](https://github.com/jm33-m0/emp3r0r/compare/v5.7.1...v5.7.2) (2026-11-06)


### Bug Fixes

* **rvvm:** harden syscall gate, descriptors, and entropy ([36ad1f1](https://github.com/jm33-m0/emp3r0r/commit/36ad1f1f4ec65a44af76b7d97a501ad66d6d75f8))
* **rvvm:** serialize interpreter runs ([ef06631](https://github.com/jm33-m0/emp3r0r/commit/ef06631024afdcc7ee454c7ebae03c825fca8c01))
* **rvvm:** skip 0 length iovecs ([eeacb58](https://github.com/jm33-m0/emp3r0r/commit/eeacb58782c5e9d7ddb68b8f739327a52b84989f))
* **rvvm:** unify non-linux error message ([92a28d7](https://github.com/jm33-m0/emp3r0r/commit/92a28d7977b8928e1451734cd81ba533aa05e197))

## [5.7.1](https://github.com/jm33-m0/emp3r0r/compare/v5.7.0...v5.7.1) (2026-11-04)


### Bug Fixes

* **ftp:** finalize download before disconnecting ([187e284](https://github.com/jm33-m0/emp3r0r/commit/187e2840e4a5eae4fa50863ca53a3c4ba6cb18ac))
* **mask:** mask writable ELF images ([862a27b](https://github.com/jm33-m0/emp3r0r/commit/862a27b54f2348bcddc15806d908c9f8c14d010d))
* **mask:** pass syscall args in ABI regs ([c237be6](https://github.com/jm33-m0/emp3r0r/commit/c237be6ad2bd5c8f3703c14be7bcd21f3a1338ef))
* **mask:** refine stager ABI for masking ([35e4aef](https://github.com/jm33-m0/emp3r0r/commit/35e4aefdd702180e384bf4fdef4e6767bcefbb8a))
* **module:** module watcher race ([6d2efa1](https://github.com/jm33-m0/emp3r0r/commit/6d2efa1877a936fd226a53c344c8359b0dac8bc4))
* **module:** report reasons why `get_file` stops ([eaaffb8](https://github.com/jm33-m0/emp3r0r/commit/eaaffb835e4c764d91387d9b470f3bb96c6dbfac))

## [5.7.0](https://github.com/jm33-m0/emp3r0r/compare/v5.6.0...v5.7.0) (2026-11-02)


### Features

* **agent:** add portable RISC-V BOF execution module and agent support ([e19afd5](https://github.com/jm33-m0/emp3r0r/commit/e19afd5b968258ee2e99a02f053217b8f0335501))
* **agent:** report the binary implementation ([cda64f9](https://github.com/jm33-m0/emp3r0r/commit/cda64f907ffdad35641da66b8d0cde5fb9ce2086))
* **agent:** stream transfers and verify digests after the job ([af74520](https://github.com/jm33-m0/emp3r0r/commit/af7452071eee378043b8c66b2b3343eddbf87866))
* **c_agent:** add put and the get_file BOF ([7e4475d](https://github.com/jm33-m0/emp3r0r/commit/7e4475d6c271afb97c9f782bbabb2c4b77d9426b))
* **c_agent:** add relay/exec host primitives and a mask gate ([e5f3af7](https://github.com/jm33-m0/emp3r0r/commit/e5f3af71bb317c78ad7942eac5e94a8cec1d55d8))
* **c_agent:** stream sessions and expose the BOF host bridge ([eaea79f](https://github.com/jm33-m0/emp3r0r/commit/eaea79f07559b5b594cbfa9b778b0781e6e37dc1))
* **cc:** pivot C agents through the socks5 BOF ([477b548](https://github.com/jm33-m0/emp3r0r/commit/477b54893076b0fcceadc83fa893e12f3f9ec4ed))
* **cc:** run exec on a C agent through the exec BOF ([156729e](https://github.com/jm33-m0/emp3r0r/commit/156729efe122576160d6ff2815da875f40179683))
* **crypto:** validate SHA-256 hex digests ([8aeee19](https://github.com/jm33-m0/emp3r0r/commit/8aeee19dae9d0d837fa2623fc97c5b3f2ba45e0a))
* **live:** bound agent round trips by the poll interval ([1b61dda](https://github.com/jm33-m0/emp3r0r/commit/1b61dda2a28149549b255b13a7b3980e9e5a1fbc))
* **modules:** add the exec BOF with shell and direct modes ([913a94c](https://github.com/jm33-m0/emp3r0r/commit/913a94cf450c7c943f6a836622a52c2cef2033a1))
* **modules:** internal parameters and per-agent hosted payloads ([f6efbde](https://github.com/jm33-m0/emp3r0r/commit/f6efbde5109217c3af1382e933b58c69a506a35c))
* **operator:** run get through the get_file module ([279ad82](https://github.com/jm33-m0/emp3r0r/commit/279ad821ab6adfbb3429bc2c11d26397c8760a85))
* **relay:** serve only operator-registered downloads ([dd50d28](https://github.com/jm33-m0/emp3r0r/commit/dd50d285b7b985896f846899c49aec09d68c74c9))


### Bug Fixes

* **bof:** remove identifiable artifacts; w^x segment packing ([ab594ab](https://github.com/jm33-m0/emp3r0r/commit/ab594abf79b69edbac1a26059922eb98dea9b276))
* **bof:** revamp riscv BOF loader to use musl ([96c2f1b](https://github.com/jm33-m0/emp3r0r/commit/96c2f1b118ec5629351be1ba2535a8387693a17f))
* **cc:** bind hosted downloads to one agent and one owner ([7eb3771](https://github.com/jm33-m0/emp3r0r/commit/7eb37715645724bdfb0fe9463e64cc15437cee07))
* **mask:** skip writable mappings when probing for ELF headers ([d3cc87f](https://github.com/jm33-m0/emp3r0r/commit/d3cc87f78c4e255a84d48d0d8787d96c3a1e6a19))
* **memmod:** be smarter with `dl*` in glibc ([342eecd](https://github.com/jm33-m0/emp3r0r/commit/342eecdf9fc14b5a7194efe9738f4de973db185d))
* **module:** always refresh payloads ([4c57ff8](https://github.com/jm33-m0/emp3r0r/commit/4c57ff826ddce938cc50f097b72d808194257032))
* **module:** bound gzip decompression ([82e624f](https://github.com/jm33-m0/emp3r0r/commit/82e624ff4bdb4307a15416fde0cb463d3903dcdf))
* **modules:** never require an internal parameter ([e03297d](https://github.com/jm33-m0/emp3r0r/commit/e03297d05e3942884275e5758c703a538822099d))
* **module:** stale module dependencies across module runs ([f31a6cf](https://github.com/jm33-m0/emp3r0r/commit/f31a6cf3aabb8111f4297d8348d2071ab9269d13))
* **module:** Windows path not handled ([ce48421](https://github.com/jm33-m0/emp3r0r/commit/ce484219c70ba14a9748883560322577e9c8a6eb))
* **relay:** drain queued frames before reporting EOF ([3261800](https://github.com/jm33-m0/emp3r0r/commit/32618008552bedf77e662270bbb723637b4c2032))
* **socks5:** quote proxy_start and dns_query command arguments ([b38e314](https://github.com/jm33-m0/emp3r0r/commit/b38e314f61068d38f2faab7a71fb904dce4b00f5))
* **socks5:** wait for the agent on its poll schedule ([7cde9ff](https://github.com/jm33-m0/emp3r0r/commit/7cde9ff2084b3e44a20be63d3e6a420cf530877d))


### Performance Improvements

* **transport:** stream poll responses and size the rate limits ([d1a511c](https://github.com/jm33-m0/emp3r0r/commit/d1a511c41aa5133fb6ea36a612eea4eb8598eb23))

## [5.6.0](https://github.com/jm33-m0/emp3r0r/compare/v5.5.1...v5.6.0) (2026-10-29)


### Features

* **c2:** complete user-defined transports and add C Tor provider ([6f68866](https://github.com/jm33-m0/emp3r0r/commit/6f6886602f38fcbf1f228f8a8e172a750267be2d))
* **c2:** remove legacy tor/cdnproxy/kcp C2 transports ([f061823](https://github.com/jm33-m0/emp3r0r/commit/f0618233b662988a350da84163b7fcd9274b2d76))
* **transport:** add pluggable agent dialers and external C2 bridges ([058e6db](https://github.com/jm33-m0/emp3r0r/commit/058e6dbfd40bbaee7417400f0bb8792c547a8efe))


### Bug Fixes

* **c_agent:** reserve gzip trailer space in miniz and harden packer helpers ([278655d](https://github.com/jm33-m0/emp3r0r/commit/278655daa1af6f5c80a07fbab7b5554464f2294a))
* **c2transport:** cap P2P file response allocation in FetchFilePeerWithEndpoint ([a334d0b](https://github.com/jm33-m0/emp3r0r/commit/a334d0bdfc76fd1cf8180721a151ea0fd8b20550))
* **c2:** treat nil C transport options as empty ([757a79c](https://github.com/jm33-m0/emp3r0r/commit/757a79c5d24f725230117942f0bad13f36a6db08))
* **cc:** harden ParseCmd quote/escape parsing and reject invalid SOCKS5 domains ([78c10fd](https://github.com/jm33-m0/emp3r0r/commit/78c10fdf8fbd0622d3bf07f947e6f1697c408049))
* **ftp:** prevent traversal/dir clobber in GenerateGetFilePaths and bound FileAllocate ([c18f76e](https://github.com/jm33-m0/emp3r0r/commit/c18f76e3334a0853fbf294454660723ebc17458a))
* **smw:** `UWOP_SAVE_NONVOL` unwind code misparse ([e99a841](https://github.com/jm33-m0/emp3r0r/commit/e99a8415a9823144918e52bad2dc4f4e5d10ba95))
* **stager_linux:** validate HTTP 2xx status and UDP sender address ([206276c](https://github.com/jm33-m0/emp3r0r/commit/206276c08bff59e41d52a925589906a3a69cbaed))
* **test:** tor transport doesn't build in Windows ([bd635c2](https://github.com/jm33-m0/emp3r0r/commit/bd635c2811f3459a17a837cd92414394dd59acd1))

## [5.5.1](https://github.com/jm33-m0/emp3r0r/compare/v5.5.0...v5.5.1) (2026-10-28)


### Bug Fixes

* **agent:** length-prefix the agent build config blob ([a2839fb](https://github.com/jm33-m0/emp3r0r/commit/a2839fbac05857945cd74e6dc0a0be0c79360288))

## [5.5.0](https://github.com/jm33-m0/emp3r0r/compare/v5.4.1...v5.5.0) (2026-10-27)


### Features

* **agent:** let each agent choose its offline grace ([7a3b8f3](https://github.com/jm33-m0/emp3r0r/commit/7a3b8f3c5fcae597ad0d13175d0981944a20ced7))
* **c_agent:** cooperate with stager sleep mask and preserve identity ([1615f84](https://github.com/jm33-m0/emp3r0r/commit/1615f84e91537c9c28807d3e3720f1214b2c0817))
* **cli:** print payload size ([a5d908d](https://github.com/jm33-m0/emp3r0r/commit/a5d908daaa3023715a57d3f1341d90ed7146e335))
* **sleep:** mask as much as possible ([a579e9a](https://github.com/jm33-m0/emp3r0r/commit/a579e9a64f0208a06cee600b1b28b8b97f301e6b))
* **stager:** add pluggable sleep mask and local PIC payloads ([595cbe6](https://github.com/jm33-m0/emp3r0r/commit/595cbe6cbb5c8aad1bd9d5076d3e3dccb5091e0a))


### Bug Fixes

* **agent:** drop heartbeats and honour agent-reported grace ([0dae635](https://github.com/jm33-m0/emp3r0r/commit/0dae635ff11882bee7c7243b50561fdec885cbfa))
* **agent:** only notify on first check-in ([6439210](https://github.com/jm33-m0/emp3r0r/commit/64392105b2c558bcd03daf9bf36fec4f5b18089e))
* **c2:** packet padding ([057cb83](https://github.com/jm33-m0/emp3r0r/commit/057cb83320b0e6314034603b67a3236c12a14ce3))
* **c2:** remove unnecessary b64 encoding ([b7230b3](https://github.com/jm33-m0/emp3r0r/commit/b7230b3749eac4d411fba41c8cd9fb7c09fe57b7))
* **c2:** use Unix milliseconds for easy parsing in C ([eb1deeb](https://github.com/jm33-m0/emp3r0r/commit/eb1deebf2cca693fb860fbb16e7dda924857fcd9))
* **race:** agent termination race ([43d4dc8](https://github.com/jm33-m0/emp3r0r/commit/43d4dc8b24d0be847b86c492e13a56cb3672c1d6))
* **server:** data race ([fe0def3](https://github.com/jm33-m0/emp3r0r/commit/fe0def30e4a1e6ca80a2ecddd1f4188b0c7bc9d4))
* **sleep:** mask every agent mapping ([d9ad0e3](https://github.com/jm33-m0/emp3r0r/commit/d9ad0e3463f7c173d79edd6508da12e154cb46d3))
* **sleep:** sleep mask should follow existing agent sleep pattern ([b860d7c](https://github.com/jm33-m0/emp3r0r/commit/b860d7c20cfb0432f9df237c5b1487d751f30aa4))
* **stager:** `argv` gets masked and corrupted ([db4780f](https://github.com/jm33-m0/emp3r0r/commit/db4780f58b75157bed70a0356a28ec3b84ff184e))
* **stager:** build as PIE when format is not PIC ([3b7e416](https://github.com/jm33-m0/emp3r0r/commit/3b7e416479ad1949f4753adf13921217d1a360a3))
* **stager:** harden LZSS and native download paths ([5b51fcf](https://github.com/jm33-m0/emp3r0r/commit/5b51fcf0fe2fe22c9be7c291cc57d6d659f6a81a))
* **stager:** rename flags to be more intuitive ([4bdf206](https://github.com/jm33-m0/emp3r0r/commit/4bdf206362ce1608bd409d5b2f5d04c9368e727a))
* **ux:** display module sizes in sane numbers instead of `0.00X MB` ([6bfe813](https://github.com/jm33-m0/emp3r0r/commit/6bfe81361b5c45fbe773d599811133cfc64b47f9))
* **ux:** some commands don't show time spent ([eb0c8b8](https://github.com/jm33-m0/emp3r0r/commit/eb0c8b87c0292c525acbf30538253e0803d17ab8))

## [5.4.1](https://github.com/jm33-m0/emp3r0r/compare/v5.4.0...v5.4.1) (2026-10-26)


### Bug Fixes

* **c2:** non-http transports are not started automatically ([73f6bc5](https://github.com/jm33-m0/emp3r0r/commit/73f6bc5bb05ee6afccfd566dba8e9f4eff06f547))
* **c2:** renew TLS certificates and support explicit https C2 URLs ([a9b1924](https://github.com/jm33-m0/emp3r0r/commit/a9b1924b5db3ae36a0f352c9d0d0db5dfe9a7b39))
* **c2:** serve h2conn and http_poll from the TLS frontend ([32e037b](https://github.com/jm33-m0/emp3r0r/commit/32e037bbc4ca004c715c589a8b867ad617f91f5e))
* **operator:** document transport ports and add generate completions ([c13b339](https://github.com/jm33-m0/emp3r0r/commit/c13b3393603f6eec2ec67fb8a37fbe9c1e787061))
* **shell:** restore shell prompt to display useful info ([edcf263](https://github.com/jm33-m0/emp3r0r/commit/edcf26374f8612cfc5806945efddbed7f6486024))

## [5.4.0](https://github.com/jm33-m0/emp3r0r/compare/v5.3.0...v5.4.0) (2026-10-25)


### Features

* **bof:** add SA linux BOFs (TrustedSec) ([7eb92ff](https://github.com/jm33-m0/emp3r0r/commit/7eb92ff82e5bd58661c6c2bf0dd37cb154ae8415))
* **c_agent:** DoH support for domain resolution ([c9f6972](https://github.com/jm33-m0/emp3r0r/commit/c9f69727423e21e360e803aa829e9558d27f45dd))
* **c_agent:** refactor C agent build ([4969c66](https://github.com/jm33-m0/emp3r0r/commit/4969c66df02c527f93ad5b3a81c1c2d4ede23608))
* descriptive payload naming ([9b69129](https://github.com/jm33-m0/emp3r0r/commit/9b691292815848c6446ea7a468fd7f5928c3d2e8))


### Bug Fixes

* **bof:** C agent BOF arg parsing error ([9e36816](https://github.com/jm33-m0/emp3r0r/commit/9e368167f29fa05092d2fa03d25ed5616509a66c))
* **bof:** c agent cant run BOFs ([c31e39d](https://github.com/jm33-m0/emp3r0r/commit/c31e39de9c08b363d2120ae696f85d830ced49b0))
* **bof:** linux bof loader should report clear error for static agents ([aa5d03c](https://github.com/jm33-m0/emp3r0r/commit/aa5d03c9faad7170efebb98029d1642bd5b18161))
* **c_agent:** apply HTTP profile from config block ([272f12e](https://github.com/jm33-m0/emp3r0r/commit/272f12ec884655abc0c8dcc6960259ff2ef7a5f7))
* **http:** improve http profile ([5ecace0](https://github.com/jm33-m0/emp3r0r/commit/5ecace045ef85de7fca0aa29f43a6844e5d9ae12))
* **memmod:** match only module basenames to avoid matching wrong files with the same needle ([ab47c5c](https://github.com/jm33-m0/emp3r0r/commit/ab47c5c3d4778f508fc4db6ff8a80c3349466ea3))
* **module:** modules in the operator-writable workspace takes precedence ([9be4730](https://github.com/jm33-m0/emp3r0r/commit/9be473074db7b67d94a97661997a477dc28afecb))

## [5.3.0](https://github.com/jm33-m0/emp3r0r/compare/v5.2.2...v5.3.0) (2026-10-16)


### Features

* **agent:** experimental C agent headers ([f4cffb6](https://github.com/jm33-m0/emp3r0r/commit/f4cffb62566a8733b123a5263fd3fe6aaf8cc252))
* **agent:** use tinycbor ([7687b95](https://github.com/jm33-m0/emp3r0r/commit/7687b950ebf6839da2e3f595cd7d7f909ac79936))
* **bof:** linux agent now doesn't ship bof loader. the old CGO loader is a module like coffloader ([4bd6a5b](https://github.com/jm33-m0/emp3r0r/commit/4bd6a5b3356ffb6c61a224c1053cd7a05cbaf252))
* **c_agent:** `so` format and PIC (malasada) ([375518d](https://github.com/jm33-m0/emp3r0r/commit/375518d1d0f7c34f4d911e25bc43d939900b8428))
* **c_agent:** C agent builder ([50a25f0](https://github.com/jm33-m0/emp3r0r/commit/50a25f074f31cbcd92ea333780ac4eeef71a43ac))
* **c_agent:** implement basic c2 functions ([de49a48](https://github.com/jm33-m0/emp3r0r/commit/de49a4883884904cae1ff41ee843694ca861c72a))
* **c_agent:** introducing C agent for emp3r0r (WIP) ([11f751c](https://github.com/jm33-m0/emp3r0r/commit/11f751c5cd8f0403d2a850ebd61bb4afff7ff645))
* **c_agent:** musl libc ([917d49f](https://github.com/jm33-m0/emp3r0r/commit/917d49f60a115d1e9be1d758d0e5073def8d69d7))
* **c2:** standardize c2 protocol ([bf6fe64](https://github.com/jm33-m0/emp3r0r/commit/bf6fe649a949a1e6d7a0b301e15b8165793b5aab))


### Bug Fixes

* **c_agent:** `getgroups` returns empty string ([cff0864](https://github.com/jm33-m0/emp3r0r/commit/cff08642d27325a45178358846d19d692170d1be))
* **c_agent:** BOF relocation issue ([4feb823](https://github.com/jm33-m0/emp3r0r/commit/4feb823ceb5e739ef914ade201ea0aff90fcc22f))
* **c_agent:** decoder bug ([afda52e](https://github.com/jm33-m0/emp3r0r/commit/afda52e1bc613d81482d1c83f42ddde683251478))
* **c_agent:** increase test/fuzz coverage and improve robustness ([2f1d5ea](https://github.com/jm33-m0/emp3r0r/commit/2f1d5ead0d4f1f1c4876395472860c5df39c41e1))
* **c_agent:** openssl not found in older environments ([f642007](https://github.com/jm33-m0/emp3r0r/commit/f642007ff3981e08581e7a9db8173079acacea60))
* **c_agent:** remove `memfd` bullshit introduced by AI slop ([21d94ef](https://github.com/jm33-m0/emp3r0r/commit/21d94efd34ef31b25be0e6a78fefd5b1cac7e708))
* **c_agent:** sysinfo ([7e754c3](https://github.com/jm33-m0/emp3r0r/commit/7e754c3b0f13ae93ee2814652fb5d1af4dba1b33))
* **dynload:** improve robustness of dynload ([7fb72fe](https://github.com/jm33-m0/emp3r0r/commit/7fb72fe7f098d60ea1408a51f1e97d84d5b5aaf0))
* **glibc:** configurable glibc version and libdl method ([fee650e](https://github.com/jm33-m0/emp3r0r/commit/fee650e380f123681ac579397f5a6b3ff69ea07f))
* **module:** BOF flags passed to local build command ([1288a36](https://github.com/jm33-m0/emp3r0r/commit/1288a366a53d71ea84aa2a8cc00fcd823b18f65e))

## [5.2.2](https://github.com/jm33-m0/emp3r0r/compare/v5.2.1...v5.2.2) (2026-10-11)


### Bug Fixes

* **operator:** previous fix didn't work, removing `cleanupConfig` ([6345733](https://github.com/jm33-m0/emp3r0r/commit/6345733e18bd3db732ad85625bccc3561f5b2323))

## [5.2.1](https://github.com/jm33-m0/emp3r0r/compare/v5.2.0...v5.2.1) (2026-10-11)


### Bug Fixes

* **operator:** never purge the C2 workspace in local mode ([5e699b4](https://github.com/jm33-m0/emp3r0r/commit/5e699b40c5f0954533ce1daf35c5392c2cd4cefd))

## [5.2.0](https://github.com/jm33-m0/emp3r0r/compare/v5.1.0...v5.2.0) (2026-10-11)


### Features

* **c2:** add QUIC C2 transport ([aac4486](https://github.com/jm33-m0/emp3r0r/commit/aac4486c1e5605f91785fa56875bb7578c19313e))


### Bug Fixes

* **build:** use `with_*` build tags to make it more intuitive ([6ff6cf6](https://github.com/jm33-m0/emp3r0r/commit/6ff6cf60495362b7634ffaa06fe252dafd542d7e))
* data race ([b31b62b](https://github.com/jm33-m0/emp3r0r/commit/b31b62ba6eccc170cc3ac8bef08acee361065382))
* **modules:** avoid shutdown deadlock ([8e87f6e](https://github.com/jm33-m0/emp3r0r/commit/8e87f6e41f5bdea675cc858e51c6a73c2d8667d7))
* report errors instead of silently fail when features are not compiled ([a9bf340](https://github.com/jm33-m0/emp3r0r/commit/a9bf340311cddcb6a613f772191208a499dc6d2e))

## [5.1.0](https://github.com/jm33-m0/emp3r0r/compare/v5.0.0...v5.1.0) (2026-10-10)


### Features

* **ech:** ECH support in C2 channels; both utls/tls are supported ([b4b224e](https://github.com/jm33-m0/emp3r0r/commit/b4b224e204ca87e8ecb30caeb3c5f3e5a37c6303))
* **operator:** remove mTLS ([80f9d59](https://github.com/jm33-m0/emp3r0r/commit/80f9d59ffc2a513dc0c1260215cc79af3be8c147))

## [5.0.0](https://github.com/jm33-m0/emp3r0r/compare/v4.24.2...v5.0.0) (2026-10-10)


### ⚠ BREAKING CHANGES

* **socks:** bind to wg interface only
* **build:** make `MagicString` consistent on builder machine, enabling major version stability
* **operator:** support multi-operator mode

### Features

* **operator:** add server side logging for operators ([5c527c6](https://github.com/jm33-m0/emp3r0r/commit/5c527c6c8fd68b6199d223c3ca70d2829a5d190d))
* **operator:** support multi-operator mode ([8593e41](https://github.com/jm33-m0/emp3r0r/commit/8593e416c09eafd182dcfc11c36fccf0c4756ba5))


### Bug Fixes

* **build:** make `MagicString` consistent on builder machine, enabling major version stability ([14ca4b4](https://github.com/jm33-m0/emp3r0r/commit/14ca4b4e376e79cbff806ec4005f4c7a216ffaef))
* **c2:** bound per-agent rate-limiter state ([85b6e07](https://github.com/jm33-m0/emp3r0r/commit/85b6e07412a55b257688d3177a398ef7b5a1cd9d))
* **ftp:** stream ownership and resource limit ([61734d4](https://github.com/jm33-m0/emp3r0r/commit/61734d46431257d714f80e0d2de64d791d3ec8d2))
* **ftp:** unregister ftp streams when closing them ([bb192b0](https://github.com/jm33-m0/emp3r0r/commit/bb192b0f9f6f1fa326233c7470a4a0f3214148aa))
* operator security ([a674b7b](https://github.com/jm33-m0/emp3r0r/commit/a674b7b6f71159f5f44da0efcb823756ecee83e8))
* **operator:** lock operator timeout in multi-operator mode ([08eed19](https://github.com/jm33-m0/emp3r0r/commit/08eed196787e8834d706d9153b16340665e98398))
* **operator:** validate stream-claim TTL independently of clock skew ([1d7f021](https://github.com/jm33-m0/emp3r0r/commit/1d7f02138488dec39815c86e09be3967fe62aad5))
* **socks5:** bind the pivot on loopback and update instructions ([eb17b52](https://github.com/jm33-m0/emp3r0r/commit/eb17b52385562ca8b711396556bb80a481e68b60))
* **socks:** bind to wg interface only ([6ecf377](https://github.com/jm33-m0/emp3r0r/commit/6ecf37757c274f0bb5922dc1b729a86293b158ac))
* **socks:** stream ownership and resource limit ([57571e3](https://github.com/jm33-m0/emp3r0r/commit/57571e3a2f52bcc3f09d0d458e64440b2a7173f7))

## [4.24.2](https://github.com/jm33-m0/emp3r0r/compare/v4.24.1...v4.24.2) (2026-10-10)


### Bug Fixes

* **docker:** rebuild builder image if needed ([aaa576d](https://github.com/jm33-m0/emp3r0r/commit/aaa576dc9211bf21c7525d4e4401cbe921a0d1a2))
* **module:** local modules should NOT check target platform ([b66c8b9](https://github.com/jm33-m0/emp3r0r/commit/b66c8b935d502c716028e501e4e168faa7492841))
* **nasm:** ship nasm with operator kit ([1805b04](https://github.com/jm33-m0/emp3r0r/commit/1805b04d26dcb858e789ad3bfd8a1e5d5505ba24))

## [4.24.1](https://github.com/jm33-m0/emp3r0r/compare/v4.24.0...v4.24.1) (2026-10-09)


### Bug Fixes

* **container:** install necessary tools so the operator container can work ([997bfaf](https://github.com/jm33-m0/emp3r0r/commit/997bfafb016a5e31140e2ec61b6778a45df6e588))

## [4.24.0](https://github.com/jm33-m0/emp3r0r/compare/v4.23.0...v4.24.0) (2026-10-09)


### Features

* **proxy:** `proxy-ns` is shipped by default ([46b018c](https://github.com/jm33-m0/emp3r0r/commit/46b018cd84c528fe4e8e3c63888b2a33fc6cf2aa))
* **wg:** user mode wireguard ([f04f50a](https://github.com/jm33-m0/emp3r0r/commit/f04f50a5aab9d7d95115f910411e4a63f41f3f27))


### Bug Fixes

* **completer:** remote path completion ([e78797d](https://github.com/jm33-m0/emp3r0r/commit/e78797d138a0b84ae2eb53d8c97e972dfa3aaac1))
* **wg:** no need to set privileges for wg ([68f1790](https://github.com/jm33-m0/emp3r0r/commit/68f179038e0eb85ac19bc5bedc98462111958980))

## [4.23.0](https://github.com/jm33-m0/emp3r0r/compare/v4.22.0...v4.23.0) (2026-10-06)


### Features

* make it possible to slim down agent size to the minimum ([e9eabc7](https://github.com/jm33-m0/emp3r0r/commit/e9eabc7326aa7106a6471259b2ee929bb78f1110))

## [4.22.0](https://github.com/jm33-m0/emp3r0r/compare/v4.21.1...v4.22.0) (2026-10-05)


### Features

* **ebpf:** `uprobe` support ([fa32b5b](https://github.com/jm33-m0/emp3r0r/commit/fa32b5b3387da49778cc50cc3c45148209ec128d))
* **elf:** ELF parsing and code searching ([35990ae](https://github.com/jm33-m0/emp3r0r/commit/35990ae9e68f7c786c4a5b8a920a2f7fd86a01af))
* **module:** `ssh_harvest` using eBPF uprobe ([f619b94](https://github.com/jm33-m0/emp3r0r/commit/f619b94df0c954db79765067f6143aece570bbcf))
* **ssh-harvester:** remove `ssh_harvester` module ([865fcfe](https://github.com/jm33-m0/emp3r0r/commit/865fcfebbba6531204f8ee1ff8090eeea2ae1a42))
* **starlark:** expose `NotifyC2` to Starlark modules ([61d1585](https://github.com/jm33-m0/emp3r0r/commit/61d1585be9ac7b25980173252235ae0e15e41015))


### Bug Fixes

* **libbpf:** `bpf_object__load` errno parsing error ([c2b529f](https://github.com/jm33-m0/emp3r0r/commit/c2b529fc87481ad61885dc2b28789abd5176c8cf))
* **libbpf:** support more registers ([f94c24c](https://github.com/jm33-m0/emp3r0r/commit/f94c24c29b9a813171ea468eb7b738c94ccef810))
* **memmod:** support 5 args ([1d6469f](https://github.com/jm33-m0/emp3r0r/commit/1d6469fa515873e03bcdd5fa489d5bbcc50f6adb))
* **module:** dependencies not built before module execution ([d1ae3aa](https://github.com/jm33-m0/emp3r0r/commit/d1ae3aa662bb9a5a7463ea98ffb700f0e09e19aa))
* **ssh_harvest:** stream creds capture to operator instead of waiting until timeout ([507a70a](https://github.com/jm33-m0/emp3r0r/commit/507a70a7195ac1317e876ca9b2de44da3b8f1854))

## [4.21.1](https://github.com/jm33-m0/emp3r0r/compare/v4.21.0...v4.21.1) (2026-10-03)


### Bug Fixes

* **ebpf:** enable ebpf features of linux modules ([8572b03](https://github.com/jm33-m0/emp3r0r/commit/8572b03f190caba7db1c889e226d22e1060610d8))
* **stager_linux:** link EXE/SO against glibc so dynload works ([475e094](https://github.com/jm33-m0/emp3r0r/commit/475e094925fa7e1037b8b0d3d268c18427ec4604))

## [4.21.0](https://github.com/jm33-m0/emp3r0r/compare/v4.20.2...v4.21.0) (2026-10-02)


### Features

* **ebpf:** enable ebpf for ported furtex modules ([ca3b501](https://github.com/jm33-m0/emp3r0r/commit/ca3b501a8d53f8d40db56e38b60c94ddc6b999f1))
* **file io:** implement io_uring based file ops ([4fc0ff9](https://github.com/jm33-m0/emp3r0r/commit/4fc0ff96c70a2fb4553aa93155fe87da50024818))
* **libbpf:** `libbpf` module; support older glibc in `memmod` ([36cb8e4](https://github.com/jm33-m0/emp3r0r/commit/36cb8e4ade13eaae1ff4aa756bba497305735e3e))
* **memmod:** support Linux ELF shared lib loading ([63c3d5b](https://github.com/jm33-m0/emp3r0r/commit/63c3d5bb6a9c8f3c609b086bfdd62f6f5fb906ef))
* **modules:** add Linux host-control Starlark modules ported from Furtex ([d2d1379](https://github.com/jm33-m0/emp3r0r/commit/d2d13799060a2523ff327759d815c1c60739a43f))
* **modules:** add Linux Starlark recon suite ported from Furtex ([83f46e8](https://github.com/jm33-m0/emp3r0r/commit/83f46e8bbadb3c4c6fe6d50b23ae9fc7d1d667fb))
* **modules:** port more tools from furtex ([7e159ac](https://github.com/jm33-m0/emp3r0r/commit/7e159ac7c5106cc433918bbcf69af7b5c8b88c10))


### Bug Fixes

* **malasada:** when built by `zig`, malasada loader cant find Go init array ([79042e7](https://github.com/jm33-m0/emp3r0r/commit/79042e7c1b13c015718f0eb621be9317877773fd))
* **memmod:** unify DLL/SO module dep lifecycle management ([bb73ae5](https://github.com/jm33-m0/emp3r0r/commit/bb73ae59dfbd15989a915b5bdbbe6ebe31fb823a))
* **stager_linux:** `RWX` LOAD segment ([0d0a095](https://github.com/jm33-m0/emp3r0r/commit/0d0a0950f7e138313ad535e7289ab22ed74d2756))
* **stager:** incorrect segments ([100a25c](https://github.com/jm33-m0/emp3r0r/commit/100a25c36460af62d5c54dfcb0c043053f370ffc))
* **starlark:** improve error handling ([85e5df2](https://github.com/jm33-m0/emp3r0r/commit/85e5df25db1b387fdcfe778934fe449d65827f01))


### Performance Improvements

* **agent:** derive first-checkin jitter from beacon profile; speed up stager e2e ([b2b10f3](https://github.com/jm33-m0/emp3r0r/commit/b2b10f3d1859c5843b7a49515f33561c3419b7af))

## [4.20.2](https://github.com/jm33-m0/emp3r0r/compare/v4.20.1...v4.20.2) (2026-09-28)


### Bug Fixes

* **stager_linux:** `mprotect` flips the whole download buffer instead of the actual payload ([f4f2211](https://github.com/jm33-m0/emp3r0r/commit/f4f2211596c8bb9904a9cb1ea4ea2eedbb252ad7))
* **stager_linux:** eliminate `SIGSTOP` and use `exit` to clean up agent process ([9bd65f7](https://github.com/jm33-m0/emp3r0r/commit/9bd65f770812ee77c047016bc595e58aa500bb1c))
* **stager_linux:** keep supervised parent ciphertext `RW`, decrypt in child ([e7060f7](https://github.com/jm33-m0/emp3r0r/commit/e7060f7eab16760ba4250c2dbc35f0caabf5fec2))
* **stager_linux:** map only malasada stage0 executable, record its size at build time ([bd6b61c](https://github.com/jm33-m0/emp3r0r/commit/bd6b61cbd8272859645944a810c0a0bebd7cabcc))
* **starlark:** do not escape returned strings ([1cf9965](https://github.com/jm33-m0/emp3r0r/commit/1cf99654f7979662339c9284999bc052c62b12c5))

## [4.20.1](https://github.com/jm33-m0/emp3r0r/compare/v4.20.0...v4.20.1) (2026-09-26)


### Bug Fixes

* **c2:** c2 frame padding ([c65324e](https://github.com/jm33-m0/emp3r0r/commit/c65324ebc0956fa5d2880fdc3702fcb37d6045cb))
* **c2:** randomize http defaults; strip http error messages ([cf6a353](https://github.com/jm33-m0/emp3r0r/commit/cf6a3536c91cbafd098edcaf0a6e99be2020264b))
* **http c2:** randomize http long poll behavior ([56a92aa](https://github.com/jm33-m0/emp3r0r/commit/56a92aa002b83853b24c6de705d6c72297c9eb19))
* **kcp:** enable QPP ([78696d3](https://github.com/jm33-m0/emp3r0r/commit/78696d3375f3bcc45082346ca515c32b36ef0a46))
* **p2p:** sanitize smb transport ([fb2336e](https://github.com/jm33-m0/emp3r0r/commit/fb2336e584a1d66ed8c4c708e6803dc2fce95152))
* **tls c2:** SNI configuration ([825cc06](https://github.com/jm33-m0/emp3r0r/commit/825cc061cfe92260317ae036e22017b933b8b68c))
* **tls:** TLS cert fingerprints ([2f0b61c](https://github.com/jm33-m0/emp3r0r/commit/2f0b61cf84517deffd95438122ee7496fd160a49))

## [4.20.0](https://github.com/jm33-m0/emp3r0r/compare/v4.19.2...v4.20.0) (2026-09-26)


### Features

* **BOF:** add SQL-BOF and C2-Tool-Collection ([9a4491d](https://github.com/jm33-m0/emp3r0r/commit/9a4491dd6305e85dd7d72b8ad72c831bfa62a5c2))


### Bug Fixes

* **c2 transport:** add timeouts to c2 transports ([ae354b7](https://github.com/jm33-m0/emp3r0r/commit/ae354b77a253713e8aaaa0124d4fe01be1da5da9))
* **c2 transport:** apply the shared rate limiter to preflight ([311effa](https://github.com/jm33-m0/emp3r0r/commit/311effa41006926ce32f9b84d144e2b9be8a2679))
* **c2 transport:** only exempt authenticated sessions from rate limiting ([69af9af](https://github.com/jm33-m0/emp3r0r/commit/69af9af7a266eb526c4219a35ce8e031ff6b80b3))
* **c2 transport:** only exempt authenticated sessions from rate limiting ([11127de](https://github.com/jm33-m0/emp3r0r/commit/11127de19282d879781d1e5cb208135b65f1c39c))

## [4.19.2](https://github.com/jm33-m0/emp3r0r/compare/v4.19.1...v4.19.2) (2026-09-15)


### Bug Fixes

* **loader_windows:** bust stale Zig cache when embedding packed blobs ([ea794aa](https://github.com/jm33-m0/emp3r0r/commit/ea794aafa5d8102c3618bbea3f71ee15f4ab9fff))

## [4.19.1](https://github.com/jm33-m0/emp3r0r/compare/v4.19.0...v4.19.1) (2026-09-14)


### Bug Fixes

* **crystal_kit:** type the SilentMoonwalk stub as a function for linkfunc ([9082852](https://github.com/jm33-m0/emp3r0r/commit/9082852b223c9b4819946f107ab98777ef7aa32c))
* **crystal-kit:** crystalpalace fails to resolve symbols ([28c6a4e](https://github.com/jm33-m0/emp3r0r/commit/28c6a4e68b64eccc6f39292a4bf6cecfa08008fb))
* **install:** install zig from the operator kit ([b9d8fa0](https://github.com/jm33-m0/emp3r0r/commit/b9d8fa02cf766d2aba0cb84bb6ce3d1055133e13))
* **loader_windows:** protect sections before running TLS callbacks ([39c87d3](https://github.com/jm33-m0/emp3r0r/commit/39c87d3866df34a8dc2c3da2994e1a12a8e29179))
* **loader_windows:** read syscall numbers from the Nt stub ([a044306](https://github.com/jm33-m0/emp3r0r/commit/a044306c81f0bb8246dc2faf2d7253e8c493227d))
* **loader_windows:** report a child crash from the loader itself ([df0f7b2](https://github.com/jm33-m0/emp3r0r/commit/df0f7b2e656d313bdf39100ac02adf2915ace127))
* **modules:** keep a config edit that races a reconcile ([1a46e08](https://github.com/jm33-m0/emp3r0r/commit/1a46e089a6d60367811b18f53a33492a657b2eb6))
* **staged_loader:** fix x86 APC injection and i386 stage symbols ([76844ff](https://github.com/jm33-m0/emp3r0r/commit/76844ff3a38db499a29e1c50c8a7feb8cdee1a32))
* **ui:** stop truncating lines ([26abb78](https://github.com/jm33-m0/emp3r0r/commit/26abb784a499ed466ad6c711fa6b58503c2bd21f))

## [4.19.0](https://github.com/jm33-m0/emp3r0r/compare/v4.18.0...v4.19.0) (2026-09-12)


### Features

* **modules:** vendor SilentMoonwalk and spoof indirect syscalls ([45634d5](https://github.com/jm33-m0/emp3r0r/commit/45634d52e0128725bac97373738c60d8374e983f))
* **staged_loader:** stage the Windows loader as a service/exe/dll host ([641f9b6](https://github.com/jm33-m0/emp3r0r/commit/641f9b6115b348735d72ee390a225afd05ce8a61))


### Bug Fixes

* **staged_loader:** compile diagnostics out of release images ([0a807a3](https://github.com/jm33-m0/emp3r0r/commit/0a807a3ef66b580a23877ea2bcff364e44de1e9f))
* **staged_loader:** make the SilentMoonwalk selftest probe opt-in ([18399ed](https://github.com/jm33-m0/emp3r0r/commit/18399edb6a316e20a4fde44ac6c967fbbbc5d880))
* **stager_linux:** load dl* and libssl on older glibc/OpenSSL ([9246760](https://github.com/jm33-m0/emp3r0r/commit/92467602e554adb16daff822efb4db333ea0d20e))
* **stager_linux:** restore the executable bit on build.sh ([42d9d19](https://github.com/jm33-m0/emp3r0r/commit/42d9d190a6edbbd392e7b294707b23f50e9c349f))
* **stager:** restored sleep & cleanup in linux stager ([e3d850c](https://github.com/jm33-m0/emp3r0r/commit/e3d850c5c6edaf4d602063522fab21c175ea197f))

## [4.18.0](https://github.com/jm33-m0/emp3r0r/compare/v4.17.0...v4.18.0) (2026-09-11)


### Features

* **p2p:** smb transport ([af65a02](https://github.com/jm33-m0/emp3r0r/commit/af65a029ccfd1493ca27a47c828c23757a45c6ee))
* **stager:** `libssl` downloader ([0d087dc](https://github.com/jm33-m0/emp3r0r/commit/0d087dcb042652d88a2215f3126246a96fc2e936))


### Bug Fixes

* **listener:** report stager HTTP write failures ([5d6535d](https://github.com/jm33-m0/emp3r0r/commit/5d6535d9a6425a4c662f95036cab657be2291094))
* remove broken xtmp module ([d723301](https://github.com/jm33-m0/emp3r0r/commit/d72330148acb552779824f0524b08e33b81ea46f))
* remove redundant `make_token` and `import_ticket` ([41daf3b](https://github.com/jm33-m0/emp3r0r/commit/41daf3b3858912cf26a3e12be2ceee03c170b973))
* **ssh_harvester:** validate maps range and bound code pattern scan ([b3a82e1](https://github.com/jm33-m0/emp3r0r/commit/b3a82e17b8cdbc7d175d892d87534a429f28c66c))
* **ui:** make active target selection race-free ([bb7d999](https://github.com/jm33-m0/emp3r0r/commit/bb7d999b92b62840d4ad284b3e68e544214d6182))

## [4.17.0](https://github.com/jm33-m0/emp3r0r/compare/v4.16.2...v4.17.0) (2026-09-09)


### Features

* **loader:** add a shellcode loader for Windows SCM-based workflows. ([f6a115d](https://github.com/jm33-m0/emp3r0r/commit/f6a115d73424ef9ab6a4229bb4bac8c079fcce4e))


### Bug Fixes

* **console:** command history not saved ([b6763ad](https://github.com/jm33-m0/emp3r0r/commit/b6763adc7af4fb166b994ecdd147615ac0577923))
* **loader:** move indirect syscalls to common/ntsys; fix stack-frame and ([4b6c7c3](https://github.com/jm33-m0/emp3r0r/commit/4b6c7c39382d690ee7963109284427fea92f0d2c))
* **module:** do not inject Windows impersonation flags where they don't make sense ([bc0f0df](https://github.com/jm33-m0/emp3r0r/commit/bc0f0df3b8503c15251435ffff417d81b21a1638))

## [4.16.2](https://github.com/jm33-m0/emp3r0r/compare/v4.16.1...v4.16.2) (2026-09-07)


### Bug Fixes

* **socks5:** DNS not working ([6b8eed4](https://github.com/jm33-m0/emp3r0r/commit/6b8eed485ed7df2ef49f5a7315d34a27592471a6))
* **socks5:** DNS support ([1d79d5a](https://github.com/jm33-m0/emp3r0r/commit/1d79d5a8e9982092e64d1dba32bdccf5c0049df5))

## [4.16.1](https://github.com/jm33-m0/emp3r0r/compare/v4.16.0...v4.16.1) (2026-09-07)


### Bug Fixes

* **agent:** guard empty/whitespace-only command frames from panicking ([4b3dfe4](https://github.com/jm33-m0/emp3r0r/commit/4b3dfe4302b1827fc158975dc1eddb97519e8d8d))
* **sanitize:** strip complete CSI/OSC terminal escape sequences ([39508a1](https://github.com/jm33-m0/emp3r0r/commit/39508a1cfc04c7f4159a9a4bd392638c5f50db00))
* **transport:** make IPinCIDR overflow-safe, emit real IPs, add ParseTarget ([eb6014c](https://github.com/jm33-m0/emp3r0r/commit/eb6014c525c0f033d595e391ef4dc3545697c91c))
* **util:** memfs — write-time RAM budget from free memory, spill to unmarked temp files ([6084a49](https://github.com/jm33-m0/emp3r0r/commit/6084a493822286eaac42fb015ce7a074f3f2f899))

## [4.16.0](https://github.com/jm33-m0/emp3r0r/compare/v4.15.0...v4.16.0) (2026-09-06)


### Features

* **module:** cifs download ([7e38ec2](https://github.com/jm33-m0/emp3r0r/commit/7e38ec2cc048e814542c2c7952b44459140fca5d))
* **module:** monitor module dir and dynamically reload modules on-demand ([1328f7a](https://github.com/jm33-m0/emp3r0r/commit/1328f7ac227a7e74106f7c3f85193ecd6e08deee))


### Bug Fixes

* improve c2 server shutdown logic ([9b71e6f](https://github.com/jm33-m0/emp3r0r/commit/9b71e6f3141e7010dc881c80793dd5f2b2e09910))
* **logging:** write logs in plaintext for better parsing compatibility ([0eecd43](https://github.com/jm33-m0/emp3r0r/commit/0eecd4381cad3897d311777901a7a14f2ecccf9b))
* **module:** promote SA/Remote-OPs BOF to top level command (without prefixes) ([104e105](https://github.com/jm33-m0/emp3r0r/commit/104e105673a9a5394cd5a5595f34b88910e8f9ab))

## [4.15.0](https://github.com/jm33-m0/emp3r0r/compare/v4.14.0...v4.15.0) (2026-09-04)


### Features

* **module:** cifs module (file upload and deletion via CIFS) ([d96c479](https://github.com/jm33-m0/emp3r0r/commit/d96c479e52d3439f277b813ea7bf6a8425bee7c1))
* **module:** SCShell ([e1b81be](https://github.com/jm33-m0/emp3r0r/commit/e1b81be5e0c05a1bfe437078b872f2a6181bf131))


### Bug Fixes

* incorrect module parameter caching ([c33e485](https://github.com/jm33-m0/emp3r0r/commit/c33e4852e10fdceb4cd9833bb061213e6117dcce))
* payload arch selection ([a23503a](https://github.com/jm33-m0/emp3r0r/commit/a23503a719b402a001834db6e9a9898dc4aaeb9f))
* prepare module dependencies ([6af129c](https://github.com/jm33-m0/emp3r0r/commit/6af129c75056e453b4a2d40fc537e5b5a051426b))

## [4.14.0](https://github.com/jm33-m0/emp3r0r/compare/v4.13.0...v4.14.0) (2026-09-03)


### Features

* **socks5:** SOCKS5 pivot relayed through agents ([463b5a3](https://github.com/jm33-m0/emp3r0r/commit/463b5a3c75bfe6bed401aee8a2e8386546a3a4dc))
* **tun2socks:** integrate `sing-tun` to enable tun2socks on operator side ([be3f58d](https://github.com/jm33-m0/emp3r0r/commit/be3f58db5449acb7b11004f9cb7766d5c79c9098))


### Bug Fixes

* **C2:** expand PFS coverage to all possible paths and improve secure conn tunnel ([5d844ea](https://github.com/jm33-m0/emp3r0r/commit/5d844ea3449aeadea1ee54cab334e789eb12f173))
* cleanup incomplete ([dfcf308](https://github.com/jm33-m0/emp3r0r/commit/dfcf308abe922a4d3f3cd51392209c7bf50c57cd))
* resolve names too in case own IP gets routed ([8ecf010](https://github.com/jm33-m0/emp3r0r/commit/8ecf010082bb9a50b17cfa72088a49b316625891))
* **tun2socks:** panic ([cb7d017](https://github.com/jm33-m0/emp3r0r/commit/cb7d017b63a0de67c2fdc8f0147b8ecb1444e219))

## [4.13.0](https://github.com/jm33-m0/emp3r0r/compare/v4.12.2...v4.13.0) (2026-09-02)


### Features

* **agent:** structured CBOR listings and --quiet for token/session completion ([36e76a3](https://github.com/jm33-m0/emp3r0r/commit/36e76a3f388f71d0dee535d2f7d9af5dfac87e54))
* **agent:** wire make_token/import_ticket into agent commands and modules ([8c6e313](https://github.com/jm33-m0/emp3r0r/commit/8c6e31338dc300a24423848667d0906bb9c43618))
* **driver:** implement Windows kernel driver loading and management ([059064c](https://github.com/jm33-m0/emp3r0r/commit/059064cc04a4ebc72fdaddeab8fa6bb3eeb4fa83))
* **kkyum:** add kkyum LOL driver module with Starlark entrypoint (demo driver loader) ([de8913e](https://github.com/jm33-m0/emp3r0r/commit/de8913ec108a81dc202589abbf2a8961603c72f1))
* **module:** implement multi-file module support with companion file caching in memfs ([a7299a3](https://github.com/jm33-m0/emp3r0r/commit/a7299a3428358b4963aa7e29ca7cdeff8fffc676))
* **priv:** implement make_token netlogon sessions and Kerberos ticket import ([7f79f9a](https://github.com/jm33-m0/emp3r0r/commit/7f79f9a6b298f11f771becbdd03655f9da4ea560))
* **SA:** detailed error reporting in starlark modules; add starlarkrunner ([b5fc1d3](https://github.com/jm33-m0/emp3r0r/commit/b5fc1d3174951a1e744bb698e0cddb33007a9708))
* **script:** add Starlark bindings for Windows driver and DLL reflective loading APIs ([04b5ec9](https://github.com/jm33-m0/emp3r0r/commit/04b5ec9461b1bdf05167ee791b51a1feb6888355))
* **syscall:** add SilentMoonwalk call-stack spoofing via cgo ([fb220ad](https://github.com/jm33-m0/emp3r0r/commit/fb220ad08a70b1c762ff4df2d5b8e434221e76b7))


### Bug Fixes

* **make_token:** netonly PTT container, atomic session-name and token fixes ([5c6b1ca](https://github.com/jm33-m0/emp3r0r/commit/5c6b1caf1412ea11f7f3372c4d82180e5ec10f46))
* **priv:** `\` escaping issue and command suggestion inconsistency ([bce4665](https://github.com/jm33-m0/emp3r0r/commit/bce4665c47b70096776f6e8aa2d714eadaa3d0fb))
* **syscall:** disable SilentMoonwalk in cgo builds, use pure-Go syscall path ([8214b43](https://github.com/jm33-m0/emp3r0r/commit/8214b4358b729e4afbe7ca764625a396b6fb6edc))

## [4.12.2](https://github.com/jm33-m0/emp3r0r/compare/v4.12.1...v4.12.2) (2026-08-26)


### Bug Fixes

* **build:** `garble` master branch has upgraded to Go 1.27. Pinning `garble` at `v0.17.0` to retain Go 1.26 compatibility ([254786f](https://github.com/jm33-m0/emp3r0r/commit/254786fa09ced60d40e0a08056f21064d09cd49c))
* **injection:** fix thread injection (`priv`) module with operator-selected token support ([a602c9f](https://github.com/jm33-m0/emp3r0r/commit/a602c9f8b3819c6622c828059d22f2fa1d0ec896))

## [4.12.1](https://github.com/jm33-m0/emp3r0r/compare/v4.12.0...v4.12.1) (2026-08-24)


### Bug Fixes

* **stager:** configurable build to address compatibility issues ([7f23309](https://github.com/jm33-m0/emp3r0r/commit/7f233097cfbfdfe1a879a0dab7ba85939f046e8f))
* **stager:** improve robustness in symbol resolution ([ce88f92](https://github.com/jm33-m0/emp3r0r/commit/ce88f9244edaf45e54408d5c83b576dc52d74104))

## [4.12.0](https://github.com/jm33-m0/emp3r0r/compare/v4.11.0...v4.12.0) (2026-08-24)


### Features

* add optional TLS to standalone listener ([37863cf](https://github.com/jm33-m0/emp3r0r/commit/37863cfdc67d9758519c8e76b457f942c1cdc866))
* replace XOR obfuscation with RC4 encryption in stager ([7c6d1e3](https://github.com/jm33-m0/emp3r0r/commit/7c6d1e30435d9a9d0d3601554bf47d3cd09bd966))
* **stager:** add libcurl transport with shared runtime dynamic loading ([7430aea](https://github.com/jm33-m0/emp3r0r/commit/7430aeaa0133fa32fa265d1f4f10d74745bef8a4))
* **stager:** modular download transports ([2d01718](https://github.com/jm33-m0/emp3r0r/commit/2d0171857f4eb09d73c128406d6992572d6954a5))
* **stager:** pluggable packer, allowing users to implement their own packer code to hide the stager payload ([afd7b1d](https://github.com/jm33-m0/emp3r0r/commit/afd7b1d4352b63e6ff20691c95a6e14ccb4de671))


### Bug Fixes

* avoid `RWX` memory allocation in unpacker code ([2effa7d](https://github.com/jm33-m0/emp3r0r/commit/2effa7dd403c379da9b66da5ba107df59a12313a))

## [4.11.0](https://github.com/jm33-m0/emp3r0r/compare/v4.10.0...v4.11.0) (2026-08-21)


### Features

* add crystal-kit module tests ([de48cad](https://github.com/jm33-m0/emp3r0r/commit/de48cad9a621265db76d29d5a526faa06cf1b349))
* add crystal-kit PICO loader and packer modules ([52db8e7](https://github.com/jm33-m0/emp3r0r/commit/52db8e761ffaa8c1734693d32b03fda9fbefe789))


### Bug Fixes

* avoid memset/memcpy relocations in crystal-kit postex-loader ([25740a0](https://github.com/jm33-m0/emp3r0r/commit/25740a07b28f090863369842896094f6c573f21a))
* **crystal-kit:** avoid memset/memcpy relocations Crystal Palace cannot process ([e0c40ea](https://github.com/jm33-m0/emp3r0r/commit/e0c40ea320cd220bc148b587d35b91b5c97db7ff))
* **crystal-kit:** harden loaders and make build portable ([d63ecde](https://github.com/jm33-m0/emp3r0r/commit/d63ecde36e6acb90d65873d1836064f189591ff7))
* **crystal-loader:** prevent potential deadlock in reader_thread ([8a6cf30](https://github.com/jm33-m0/emp3r0r/commit/8a6cf307ff47e87ff346eda185ce5803e2c54f0e))
* **modcustom:** ensure deterministic command generation by sorting flags and adding shell quoting ([c6f5170](https://github.com/jm33-m0/emp3r0r/commit/c6f51700a7283620af58580b55ed3aa8b7d86a55))
* silent moon walk generates broken callstack ([d493318](https://github.com/jm33-m0/emp3r0r/commit/d493318cfa1ea609839554ab7171ae079890b643))

## [4.10.0](https://github.com/jm33-m0/emp3r0r/compare/v4.9.2...v4.10.0) (2026-08-16)


### Features

* add SA BOF ([7e3046c](https://github.com/jm33-m0/emp3r0r/commit/7e3046ce8662e3924e208acd8f03221d79359607))
* add Vectored Exception Handler for COFF/BOF execution safety on Windows ([50d7d27](https://github.com/jm33-m0/emp3r0r/commit/50d7d276a6ca224daa235cb82f6fce0565706c88))
* add Windows build steps for COFFLoader and BOF fixtures ([43cada0](https://github.com/jm33-m0/emp3r0r/commit/43cada001a3719f5448f1388c494d3df5cae8af8))
* adopt coffloader for Windows BOF loading ([2ad97fd](https://github.com/jm33-m0/emp3r0r/commit/2ad97fd00e4c0e084520358130af29daa898f9c0))
* **agent:** add exponential reconnect backoff ([61344d7](https://github.com/jm33-m0/emp3r0r/commit/61344d7a4be054cb5a30353d4faaac1d264ebd71))
* coffloader module from Sliver ([f8843da](https://github.com/jm33-m0/emp3r0r/commit/f8843da8e9a61ad922478eed8c4fd8f53549a005))
* **config:** add operator idle timeout option ([37df3d5](https://github.com/jm33-m0/emp3r0r/commit/37df3d578c6244134e5e0e737d9cde1e00667ac1))
* **config:** default operator idle timeout to 30 minutes ([7f036d7](https://github.com/jm33-m0/emp3r0r/commit/7f036d77054055a59b18db9bf12b30ef5e12653e))
* fork `memmod` from wireguard-windows and make it use indirect syscalls ([a87b487](https://github.com/jm33-m0/emp3r0r/commit/a87b4872848028d67c8a4f6c3f96f27f45c1003e))
* implement CRT symbol resolution for bare imports on Windows ([c88d9ed](https://github.com/jm33-m0/emp3r0r/commit/c88d9edade8b7568163cfdfad64fe21d3f7c0eb4))
* implement operator idle tracking and enhance command dispatch logging ([57e9e07](https://github.com/jm33-m0/emp3r0r/commit/57e9e072323c5c5374634dc92c613cf5cd85dfb8))
* selective build (only builds selected payload types to save time) ([92912e2](https://github.com/jm33-m0/emp3r0r/commit/92912e234f89b05bfbe618b43bfa8ae9264d8103))
* **server:** enforce operator-idle admission and queue commands ([c409209](https://github.com/jm33-m0/emp3r0r/commit/c409209611e7d532bf098abeb8899faacf53d233))
* **server:** gate all agent routes on operator presence and idle ([5bae8a0](https://github.com/jm33-m0/emp3r0r/commit/5bae8a0a4e97cabf22c7dd1b3d827b232da1fe7b))


### Bug Fixes

* ensure COFF arguments are packed with zero values when missing ([7b126bf](https://github.com/jm33-m0/emp3r0r/commit/7b126bfb75f14a90272d36b9b65e930a5262ed88))
* operator idle timeout handling and last-seen consistency ([9de5a28](https://github.com/jm33-m0/emp3r0r/commit/9de5a28f9930cd7ef9ecbe353253ac3615691bf4))
* **operator:** use fresh agent entry for last seen status ([cb78da0](https://github.com/jm33-m0/emp3r0r/commit/cb78da0ece83767f7b179caa34d9453ab80edb26))
* **server:** reject check-in payload UUID mismatches ([342c9b2](https://github.com/jm33-m0/emp3r0r/commit/342c9b286cb89d9d65028c12fa0a39d788d4e437))
* Starlark argument handling ([285ef18](https://github.com/jm33-m0/emp3r0r/commit/285ef1833cf485859940e61261853aa428cf2fd4))

## [4.9.2](https://github.com/jm33-m0/emp3r0r/compare/v4.9.1...v4.9.2) (2026-08-10)


### Bug Fixes

* `ldapsearch` doesn't return anything ([7d0a598](https://github.com/jm33-m0/emp3r0r/commit/7d0a5983b7c64475e8967841f27dfb9cfd4652fd))
* donut not automatically installed ([70073f0](https://github.com/jm33-m0/emp3r0r/commit/70073f043fa97307c1b862ee327e7fcdfd026dd2))
* module flags incorrectly cached and sent ([2abe8ae](https://github.com/jm33-m0/emp3r0r/commit/2abe8aeb1e6e7e22041d6480c356cfc3812b4b0a))
* starlark crashes agent process ([6ed4506](https://github.com/jm33-m0/emp3r0r/commit/6ed45063a2bda8e7a0c45bdde14e744a26f03790))

## [4.9.1](https://github.com/jm33-m0/emp3r0r/compare/v4.9.0...v4.9.1) (2026-08-10)


### Bug Fixes

* `--token` autocompletion should only provide SID ([9c9d02d](https://github.com/jm33-m0/emp3r0r/commit/9c9d02d70029dd38daaabe2f8387dcf980d5d6f3))
* `build.py` output is not in order ([93b9b6d](https://github.com/jm33-m0/emp3r0r/commit/93b9b6d9bdd586a9c4e52cad3d2df1505671b0a0))
* `list_tokens` autocompletion ([d329e76](https://github.com/jm33-m0/emp3r0r/commit/d329e762bf1a31f6ab55b29541766eed01e3f0a5))
* `RevertThread` error ([f5a7185](https://github.com/jm33-m0/emp3r0r/commit/f5a7185988030adda7b8a8c5e6e2ab0be50a1652))
* `steal_token` should support `--token` parameter too ([8e81938](https://github.com/jm33-m0/emp3r0r/commit/8e819389d10f3c2de9ba9315055c617ceca47f2b))
* binary data gets printed with BOF ([10900db](https://github.com/jm33-m0/emp3r0r/commit/10900dbc2b02eeac0253e6e20dd1a1b440929397))
* goffloader crash ([adaf785](https://github.com/jm33-m0/emp3r0r/commit/adaf7858fa788485861ee0b72f4ae13411c4f6e3))
* output pane needs to be wider ([84e2852](https://github.com/jm33-m0/emp3r0r/commit/84e285257ab369aea7119bbb33ddd2fa821ad774))

## [4.9.0](https://github.com/jm33-m0/emp3r0r/compare/v4.8.0...v4.9.0) (2026-08-09)


### Features

* allow modules to run with cached token ([aa4566b](https://github.com/jm33-m0/emp3r0r/commit/aa4566b0b524de530022fdf6a424a8baef4e261c))
* implement direct syscalls and token manipulation primitives for Windows ([98b2d73](https://github.com/jm33-m0/emp3r0r/commit/98b2d732c6849e52f1173afa80cae7c1a4bc96c3))
* run BOFs with token ([a7c92f7](https://github.com/jm33-m0/emp3r0r/commit/a7c92f7cce0258700010dbea868d3b62f2102d73))
* starlark engine passes token to scripts ([8e8b4cb](https://github.com/jm33-m0/emp3r0r/commit/8e8b4cbaeee815ba2548888f569fbf37b01cf773))
* **syscall:** add Windows syscall support for amd64 architecture ([1bbb0fc](https://github.com/jm33-m0/emp3r0r/commit/1bbb0fc2fa2149ae4288130a4c76d797df06aaa7))


### Bug Fixes

* `.exe` suffix shouldn't be blindly added ([970c75a](https://github.com/jm33-m0/emp3r0r/commit/970c75a903ce926f78cc0ef07ad91c5481fc3350))
* improve error reporting in thread token impersonation ([b37c2a3](https://github.com/jm33-m0/emp3r0r/commit/b37c2a34e8588bdb770c08365f5bc00a5a957c9f))
* improve stability of `steal_token` ([b7f4b64](https://github.com/jm33-m0/emp3r0r/commit/b7f4b641db9afdbfac9f2e4d102866b4891b416b))
* make starlark modules aware of thread token ([029acc4](https://github.com/jm33-m0/emp3r0r/commit/029acc46a5395b9e64f6b0bb613b0fdc87cc49f7))

## [4.8.0](https://github.com/jm33-m0/emp3r0r/compare/v4.7.1...v4.8.0) (2026-07-26)


### Features

* `impersonate` starlark module ([c324c54](https://github.com/jm33-m0/emp3r0r/commit/c324c54f96f839fc0fc1c2b6d0aaeb627b3fc5f8))
* expose agent functions to starlark ([a06ef86](https://github.com/jm33-m0/emp3r0r/commit/a06ef865d8866085640a83d0b99d86649691e98e))


### Bug Fixes

* `main()` causes the scripts to run twice ([ec2672e](https://github.com/jm33-m0/emp3r0r/commit/ec2672edcdc26062f46aa8eb695336f73549c279))
* do not terminated active session on key error ([c2e2b27](https://github.com/jm33-m0/emp3r0r/commit/c2e2b27ca7cf799f722b50337ccd82d18f06b89b))
* int len ([47f5494](https://github.com/jm33-m0/emp3r0r/commit/47f5494dfbfd78d06c57ae251025738701ede355))
* silent key verification error to avoid console being overflown by errors ([a48c8ea](https://github.com/jm33-m0/emp3r0r/commit/a48c8ea4b0a66f7242a2ba122687d0c5c3db8320))

## [4.7.1](https://github.com/jm33-m0/emp3r0r/compare/v4.7.0...v4.7.1) (2026-07-26)


### Bug Fixes

* implement utility functions in Go for starlark ([6d68fa5](https://github.com/jm33-m0/emp3r0r/commit/6d68fa53de20e36bd214a9795191949fe2213c6d))
* improve panic recovery in starlark runners ([3ba7111](https://github.com/jm33-m0/emp3r0r/commit/3ba7111b2aa9398087f5c6a162cc833a55a37267))
* starlark script syntax ([5a0174f](https://github.com/jm33-m0/emp3r0r/commit/5a0174f89634b63ac19f293b08a45f05d14a36e8))
* translating SA BOFs into starlark ([d9a8cd0](https://github.com/jm33-m0/emp3r0r/commit/d9a8cd01892ddb53fa5dc00003f1c6854a7e6a95))

## [4.7.0](https://github.com/jm33-m0/emp3r0r/compare/v4.6.1...v4.7.0) (2026-07-24)


### Features

* add linux syscall proxy for starlark ([ec89e36](https://github.com/jm33-m0/emp3r0r/commit/ec89e369af672ab418853e9fd91615242ad9aca9))
* add priv manipulation modules for Windows targets ([70c6c2c](https://github.com/jm33-m0/emp3r0r/commit/70c6c2c47432ebdfe3b1b08bc6458ebe915bc3c2))


### Bug Fixes

* `ps` should be rewritten for every platform in absence of gopsutils ([e3740c8](https://github.com/jm33-m0/emp3r0r/commit/e3740c8ac929451e34eef06377c1f9adfb665a14))
* add recover for module runners to avoid crashing the whole agent process ([e21e64a](https://github.com/jm33-m0/emp3r0r/commit/e21e64abaca172fa27242d8b35ddd4b298698600))
* arch-aware syscalls for starlark ([4d628dd](https://github.com/jm33-m0/emp3r0r/commit/4d628dd235d360384319c689ef3879910ae2f5e8))
* do not print namespace in `ps` when running on Windows ([544970b](https://github.com/jm33-m0/emp3r0r/commit/544970bba0d155e512e674bbaa7dc30e19166dec))
* failed racing test ([40b2f5f](https://github.com/jm33-m0/emp3r0r/commit/40b2f5f25f8a0dec62e07e96144af7bf986969bc))
* handle native exception to avoid crash ([6f823f2](https://github.com/jm33-m0/emp3r0r/commit/6f823f2a4f362b62b432cb41488a395a1bd3b95f))
* improve error handling in coffloader ([3562af5](https://github.com/jm33-m0/emp3r0r/commit/3562af5e585ba628e3bb0c7833e9e15298661eed))
* incomplete info in Linux process listing ([47b4841](https://github.com/jm33-m0/emp3r0r/commit/47b4841bcec8a4d5eda3d76613f8fab51305310c))
* remove `sysinfo` command in favor of BOF/starlark ([c6659a2](https://github.com/jm33-m0/emp3r0r/commit/c6659a2edb23bf147743cb0fe77129b11baaf0b3))
* remove gopsutils ([227b942](https://github.com/jm33-m0/emp3r0r/commit/227b9424408f5f59f5e1e8ff4e73dcda6908d1fc))
* replace go-sockaddr with my own fork ([fbc06c5](https://github.com/jm33-m0/emp3r0r/commit/fbc06c5b041aae7cfef5b6aaae0662561a8f7c69))
* use native win32 api instead of exec ([e4e132b](https://github.com/jm33-m0/emp3r0r/commit/e4e132b603c756d57af372221fec1f49dc7b0522))

## [4.6.1](https://github.com/jm33-m0/emp3r0r/compare/v4.6.0...v4.6.1) (2026-07-22)


### Bug Fixes

* `shellcode_stager` is now `stager` with support of exe/so/raw formats ([d540070](https://github.com/jm33-m0/emp3r0r/commit/d54007026972fa53fe210889bcdcdd92f494bceb))
* automatically install donut ([2709ab2](https://github.com/jm33-m0/emp3r0r/commit/2709ab254aad67377c58d561e13154bd36b77e42))
* handle memfs paths ([e902e6f](https://github.com/jm33-m0/emp3r0r/commit/e902e6fce43a0f81dc3dd159482731ee17626985))
* improve usability of payload generator ([0b616f9](https://github.com/jm33-m0/emp3r0r/commit/0b616f97fa0dcc0de8df8521dc0e4b54f2c90157))
* p2p file transfer ([638f1b4](https://github.com/jm33-m0/emp3r0r/commit/638f1b4f5ae86d2769f55d671b5b16fbbbb493e0))
* p2p file transfer should use p2p mesh transport ([ed9c1ef](https://github.com/jm33-m0/emp3r0r/commit/ed9c1ef81f60725f4bb87a81985c92db385d6e24))
* remove compression from listener as malasada has built-in compression ([2e0d0f0](https://github.com/jm33-m0/emp3r0r/commit/2e0d0f00e46a33e7d5891dd9e0c10d992e4a45ea))
* remove deprecated flag ([be3447b](https://github.com/jm33-m0/emp3r0r/commit/be3447bdd9629bdd1b5633a63223692f256891d4))
* revamp p2p mesh, make p2p ports dynamic, improve p2p file system ([d5b6723](https://github.com/jm33-m0/emp3r0r/commit/d5b6723713af11e4640bbc494f5c92b799cc76a0))
* specify DLL entry function for donut ([0136e87](https://github.com/jm33-m0/emp3r0r/commit/0136e8721d7ed6bbf6e23de12eb77a2439ab4778))

## [4.6.0](https://github.com/jm33-m0/emp3r0r/compare/v4.5.1...v4.6.0) (2026-07-21)


### Features

* add malasada to generate shellcode payload for Linux shared library agents ([1d82cff](https://github.com/jm33-m0/emp3r0r/commit/1d82cffe24fb1797ebb9f6bf2364a2b838e19ff8))
* remove `elf` module type in favor of BOFs ([3bc9f27](https://github.com/jm33-m0/emp3r0r/commit/3bc9f2725de59f3dca8349f57a2e31b3c7bb4abe))


### Bug Fixes

* `shellcode_stager` can't print debug logs ([8624470](https://github.com/jm33-m0/emp3r0r/commit/86244706284d4e83385e11291119e8f7282054ed))
* `shellcode_stager` downloader error ([01c18f9](https://github.com/jm33-m0/emp3r0r/commit/01c18f9559e09beb6f7f0a6a20e42e1c19fd4d2a))
* clean up `shellcode_stager` bloat in favor of Linux shellcode agent ([26e60dd](https://github.com/jm33-m0/emp3r0r/commit/26e60dd1e744a7408277ef4e0e2c18c5e9fb836b))
* link to glibc 2.17 in `zig` shared library builds ([0e5cc31](https://github.com/jm33-m0/emp3r0r/commit/0e5cc31d5885a777d50e5c2be5a72bdf27dab9c7))
* remove `loader` stage to serve reflective shellcode loader directly ([5436ea4](https://github.com/jm33-m0/emp3r0r/commit/5436ea4a88eb2757ecec913a805ee224b9c82868))
* use of RWX memory in stager ([6042fa7](https://github.com/jm33-m0/emp3r0r/commit/6042fa79100ed9e96260da899e2dbd498d51fa3d))

## [4.5.1](https://github.com/jm33-m0/emp3r0r/compare/v4.5.0...v4.5.1) (2026-07-20)


### Bug Fixes

* `goffloader` leaves lingering BOF memory ([966bc63](https://github.com/jm33-m0/emp3r0r/commit/966bc63354dffee18bebe686c8b6a276cc054954))

## [4.5.0](https://github.com/jm33-m0/emp3r0r/compare/v4.4.0...v4.5.0) (2026-07-17)


### Features

* add Kerbeus-BOF ([ad44d43](https://github.com/jm33-m0/emp3r0r/commit/ad44d432f26348cce06431cd71b6cc0f3efb5632))
* add Remote-OPs BOF collection ([391a811](https://github.com/jm33-m0/emp3r0r/commit/391a8110b9758aaf9c68408fd1eeae5d7dbe3032))
* SA BOFs ([0549e7f](https://github.com/jm33-m0/emp3r0r/commit/0549e7f5a86086ed7311ae47b952ba4b208e27f7))


### Bug Fixes

* `--debug` doesn't keep tmux session ([1a9371a](https://github.com/jm33-m0/emp3r0r/commit/1a9371af67206f51e9fd6cfa46bfa2ae5d4c53c3))
* broken `config.json` in RemoteOPs ([0ee2624](https://github.com/jm33-m0/emp3r0r/commit/0ee26243ce9942d5c6d998e37571abb9df2a2542))
* check for module name conflicts ([f23ddf7](https://github.com/jm33-m0/emp3r0r/commit/f23ddf7679940f672e3f7bdb778518d76f940811))
* conflict key ([4daea86](https://github.com/jm33-m0/emp3r0r/commit/4daea86030917300464c3ff106eed0b8371c8f20))
* ensure consistency in BOF arg packing ([f9f642d](https://github.com/jm33-m0/emp3r0r/commit/f9f642d1b22c79739f145699c07ff4dcd7b81422))
* module loading panic ([4043bca](https://github.com/jm33-m0/emp3r0r/commit/4043bcac470893dbde186a7c42d6aa4249ea9ef7))
* module name conflict ([2f71574](https://github.com/jm33-m0/emp3r0r/commit/2f71574f428815c75941ce49959b33f161876f50))
* optimize building workflow ([db882d2](https://github.com/jm33-m0/emp3r0r/commit/db882d2ac975171383d743144956aa47a55aa351))
* permission error ([055a6e9](https://github.com/jm33-m0/emp3r0r/commit/055a6e90b0883b320368d5d783b4242219133eb0))
* simplify module manifest template ([9b595d7](https://github.com/jm33-m0/emp3r0r/commit/9b595d7887361bab40294bd26b9d51c8e24d5f92))
* switch to a maintained goffloader branch ([d6ffceb](https://github.com/jm33-m0/emp3r0r/commit/d6ffceb84824a98ee34c5c698ed4d7fab957fa04))
* unify module args format and parsing ([1d4368e](https://github.com/jm33-m0/emp3r0r/commit/1d4368e1b77eac28e462d6dccfeebf9cf75819de))

## [4.4.0](https://github.com/jm33-m0/emp3r0r/compare/v4.3.0...v4.4.0) (2026-07-14)


### Features

* implemented a Go proxy of WIN32 APIs for Starlark scripting ([e96c112](https://github.com/jm33-m0/emp3r0r/commit/e96c112c5d5e7d729ba3ab6ac3377fa5ee587055))
* port some SA BOFs into starlark ([4f2cf5a](https://github.com/jm33-m0/emp3r0r/commit/4f2cf5a7c815e404844a195cd50291a65ef9bd98))
* support modules with multiple files ([bc67d47](https://github.com/jm33-m0/emp3r0r/commit/bc67d47145299a644b6759f0fc40e792857e6a0c))


### Bug Fixes

* do not attempt C2 connection before `preflight` ([46278b2](https://github.com/jm33-m0/emp3r0r/commit/46278b24412dd517e90cd5522865372d4ba70955))
* high CPU usage on non-Linux platforms ([d5c8691](https://github.com/jm33-m0/emp3r0r/commit/d5c86913000d0dbcf78ad72a9d8a7bcf063136f4))
* reduce frictions in deployment ([6cae369](https://github.com/jm33-m0/emp3r0r/commit/6cae3698e33f6674bfb0d4f34621329db0b43007))
* repeated path name ([f1ca240](https://github.com/jm33-m0/emp3r0r/commit/f1ca240ebcd4f70b0b37d09f29b192b20f032eaa))

## [4.3.0](https://github.com/jm33-m0/emp3r0r/compare/v4.2.5...v4.3.0) (2026-06-22)


### Features

* a practical demo module written in starlark ([57ad526](https://github.com/jm33-m0/emp3r0r/commit/57ad5265648c44df1c952986d35777960fa59250))
* implement scripting engine to support python-like modules ([8a5c440](https://github.com/jm33-m0/emp3r0r/commit/8a5c440484450cdbc64aa8ea431c8f6b245caa98))


### Bug Fixes

* BOF modules fail to compile ([351a304](https://github.com/jm33-m0/emp3r0r/commit/351a304dee54f2253cacfdd2590eeabb6fc49137))
* broken C2 shell ([6da47fd](https://github.com/jm33-m0/emp3r0r/commit/6da47fd477f243a3b0e2db19b9f1ad75c36919f1))
* correct EUID conditional syntax in install.sh ([#573](https://github.com/jm33-m0/emp3r0r/issues/573)) ([3d9ee7e](https://github.com/jm33-m0/emp3r0r/commit/3d9ee7eba3bb801d8c142c97de6e34325dd73aaa))
* global rate limit for pre-auth requests ([51c31bc](https://github.com/jm33-m0/emp3r0r/commit/51c31bc900e39f6b18c7e3a52d3f5dd60df370ed))
* incorrect config unarchiving causing operator failure ([c1601a8](https://github.com/jm33-m0/emp3r0r/commit/c1601a8b6cf17f80777afb3d0d3f829820bc9a00))
* limit POST body size to 50MB ([246743d](https://github.com/jm33-m0/emp3r0r/commit/246743d804e6cdf444d4b945b357a3f8f341c05f))
* limit retries on inter-agent file transfer ([f9137e8](https://github.com/jm33-m0/emp3r0r/commit/f9137e85e4f5ad15f1c9856dbba2e507e5719178))
* preflight unreachable ([43a0d38](https://github.com/jm33-m0/emp3r0r/commit/43a0d384ba400450bf0908b8b539c845a5c30897))
* rate limiting breaks file transfer ([6866c1b](https://github.com/jm33-m0/emp3r0r/commit/6866c1b1ce7216b97b5b35412d7047861208f743))
* starlark_ps format bug ([ad87df5](https://github.com/jm33-m0/emp3r0r/commit/ad87df52fe8428c68b189a0cda8b7569a2034b35))

## [4.2.5](https://github.com/jm33-m0/emp3r0r/compare/v4.2.4...v4.2.5) (2026-05-31)


### Bug Fixes

* disable hardware query ([889e72c](https://github.com/jm33-m0/emp3r0r/commit/889e72c5881b61ef827082ce8af1a69dc82ec534))
* improve compatibility with existing CS BOFs ([3ef6b0e](https://github.com/jm33-m0/emp3r0r/commit/3ef6b0ebd52c151b6962f9ab5650e56677e17cf6))

## [4.2.4](https://github.com/jm33-m0/emp3r0r/compare/v4.2.3...v4.2.4) (2026-04-28)


### Bug Fixes

* users should be able to specify C2 server ports in command line ([478882f](https://github.com/jm33-m0/emp3r0r/commit/478882f1de217192e1575672652ad4b61638cdeb))

## [4.2.3](https://github.com/jm33-m0/emp3r0r/compare/v4.2.2...v4.2.3) (2026-04-26)


### Bug Fixes

* optimise installer for edge cases ([2393940](https://github.com/jm33-m0/emp3r0r/commit/2393940ef9ff93dd5013a35b3accc55783c7dbb3))

## [4.2.2](https://github.com/jm33-m0/emp3r0r/compare/v4.2.1...v4.2.2) (2026-04-22)


### Bug Fixes

* enhance installation instructions for WireGuard setup and persist runtime directory ([3895476](https://github.com/jm33-m0/emp3r0r/commit/38954768808b5c6d0529a16f9c9228894ce2eaf9))
* enhance WireGuard connection logging and add persistent keepalive interval ([008e5c0](https://github.com/jm33-m0/emp3r0r/commit/008e5c0a8505b004a7dda75bb1013efcc7a23feb))
* improve operator disconnection handling ([458c05f](https://github.com/jm33-m0/emp3r0r/commit/458c05f218d2095972fdce818170494568f3e66b))

## [4.2.1](https://github.com/jm33-m0/emp3r0r/compare/v4.2.0...v4.2.1) (2026-04-20)


### Bug Fixes

* `--stager` flag doesn't work ([fee3f6a](https://github.com/jm33-m0/emp3r0r/commit/fee3f6a9205334e66ff5b9d255384baa162cb7ef))
* `listener` should support memfs and utilise `ReadFileAgent` ([0f5fdd5](https://github.com/jm33-m0/emp3r0r/commit/0f5fdd5f390e9d24e7d37c322f15b8e8d7909401))
* enhance memfs path handling and storage strategy in file transfer ([4878ebc](https://github.com/jm33-m0/emp3r0r/commit/4878ebcd18b9935f704f7ea828fa91a05157cab5))
* flag value auto-completion for module commands ([ab143f2](https://github.com/jm33-m0/emp3r0r/commit/ab143f2d5109fda40d1078e4eec30d425bb661bd))
* handle operator disconnection and log message on TCP closure ([30fb3b1](https://github.com/jm33-m0/emp3r0r/commit/30fb3b11fac9467526ca036ff7a9850c29bebf5b))
* improve installer UX by giving users a tar archive and instructions to install (compiled) emp3r0r on operator nodes ([3f164d8](https://github.com/jm33-m0/emp3r0r/commit/3f164d85300d63f5ffb49ad9ec91a762c0991da9))
* lack of lifecycle management in listener module ([6d34b42](https://github.com/jm33-m0/emp3r0r/commit/6d34b42e041706d397b6e10dbc520416e6485e90))
* update installation instructions for operator capabilities and wireguard setup ([fcede6e](https://github.com/jm33-m0/emp3r0r/commit/fcede6e9e3045127ff5b5d7206768badc5de40ea))
* update listener command options and improve stager handling ([7c0c945](https://github.com/jm33-m0/emp3r0r/commit/7c0c945a9697e475441af4612f80141ffe800901))
* update mmap function signature to return void pointer ([0fe5128](https://github.com/jm33-m0/emp3r0r/commit/0fe5128fe2f7be46d87125cbb86e7e131135ddee))

## [4.2.0](https://github.com/jm33-m0/emp3r0r/compare/v4.1.0...v4.2.0) (2026-04-19)


### Features

* implement indirect syscalls via vDSO gadget resolution to evade eBPF-based monitoring ([849e183](https://github.com/jm33-m0/emp3r0r/commit/849e1834d817d79012a15978d16eaef3273693be))
* implement XOR encryption for staged blobs ([e355ae6](https://github.com/jm33-m0/emp3r0r/commit/e355ae6f2be0fd41b4e8e7d56995c982f00c62b4))
* refactor `shellcode_stager` to 3 stages, significantly reducing stage0 size ([ce6999a](https://github.com/jm33-m0/emp3r0r/commit/ce6999ac796cc4259d31c33ec5b345d949e75b8e))


### Bug Fixes

* allocate stack via alloca to stay within valid VMA ([4e367a5](https://github.com/jm33-m0/emp3r0r/commit/4e367a574d00885b9c6e253d19869ee796f8667f))
* improve memory reallocation logic in shellcode stager downloader ([664ec86](https://github.com/jm33-m0/emp3r0r/commit/664ec8648283e8a4fabec1f036a0e5aa5682a118))
* use syscall gadget instead of direct syscall ([ab9d548](https://github.com/jm33-m0/emp3r0r/commit/ab9d548874da4699b2a3cb605cef75760d700bff))

## [4.1.0](https://github.com/jm33-m0/emp3r0r/compare/v4.0.3...v4.1.0) (2026-04-18)


### Features

* default to `http_poll` transport for flexibility ([da2a66f](https://github.com/jm33-m0/emp3r0r/commit/da2a66f70a4335adfb8b229d06054ff26453c06c))
* revamp module system to invoke modules as cobra commands, ensuring UX consistency ([6093b1f](https://github.com/jm33-m0/emp3r0r/commit/6093b1f0cf24186e44c35890f67c53b5297e88c2))


### Bug Fixes

* enhance agent disconnection and UUID handling ([de981be](https://github.com/jm33-m0/emp3r0r/commit/de981beae2e29761460ba193e3f8f5bd47c465d2))
* wrong handler for h2conn after changing default c2 transport ([ddde5e4](https://github.com/jm33-m0/emp3r0r/commit/ddde5e4b3c8521221110e5c4d2eba99226a08f4b))

## [4.0.3](https://github.com/jm33-m0/emp3r0r/compare/v4.0.2...v4.0.3) (2026-04-17)


### Bug Fixes

* enhance agent key retrieval with improved locking mechanism ([49ba778](https://github.com/jm33-m0/emp3r0r/commit/49ba778c1d998c5c004c8ad937a180ac82e7f2b7))
* improve agent key management with safe access and encapsulation ([25780f4](https://github.com/jm33-m0/emp3r0r/commit/25780f4d8277c3a3860ea82c4302a0b28079aa02))

## [4.0.2](https://github.com/jm33-m0/emp3r0r/compare/v4.0.1...v4.0.2) (2026-04-17)


### Bug Fixes

* installation errors ([d80eb03](https://github.com/jm33-m0/emp3r0r/commit/d80eb03a9bd0037e4bacc7f68a2508ec20c211ca))

## [4.0.1](https://github.com/jm33-m0/emp3r0r/compare/v4.0.0...v4.0.1) (2026-04-17)


### Bug Fixes

* [#558](https://github.com/jm33-m0/emp3r0r/issues/558) ([d0ab749](https://github.com/jm33-m0/emp3r0r/commit/d0ab7497497459081f8c2a7ba6808bbea90276da))

## [4.0.0](https://github.com/jm33-m0/emp3r0r/compare/v3.22.1...v4.0.0) (2026-04-13)


### ⚠ BREAKING CHANGES

* bump version to v4

### Features

* add MeshRoute to agent structure and update system details gathering ([9a82e29](https://github.com/jm33-m0/emp3r0r/commit/9a82e291d886810dbc96bab765f70e942b4d9d8c))
* add PersistentRouter support across configuration and command handling ([f620fa2](https://github.com/jm33-m0/emp3r0r/commit/f620fa24e2a27624057add4c8af903c9ef0bd842))
* bump version to v4 ([c5d19bb](https://github.com/jm33-m0/emp3r0r/commit/c5d19bb098cdc1877c9af544456ab36b88ef610f))
* Enhance error logging and preflight feature ([4481959](https://github.com/jm33-m0/emp3r0r/commit/44819592527bbc659e2a20b02dd40a9cacb1f504))
* enhance mesh relay functionality and update peer handling with address support ([aa638f6](https://github.com/jm33-m0/emp3r0r/commit/aa638f67affe44f6340f7faa9c64c34b87b3855a))
* implement Notify log method with configurable broadcast handler for operator console notifications ([e1a19a9](https://github.com/jm33-m0/emp3r0r/commit/e1a19a94b0ac555adc31e47415736a68731b1703))
* implement plain HTTP (beacon) C2 transport and improve agent enrollment synchronization ([cd5d901](https://github.com/jm33-m0/emp3r0r/commit/cd5d901464e8da674ed29194fbbbac906966c2cb))
* Implement session management and duplicate prevention for agents ([88e7b6b](https://github.com/jm33-m0/emp3r0r/commit/88e7b6b0d57b1d9d47e4e6d0bb38c1616106e7d2))
* Implement session reconciliation and legacy session handling ([8497f00](https://github.com/jm33-m0/emp3r0r/commit/8497f00ccd6a41c95c05b153a758eaafecb2243e))
* implement UpdateAgentLastSeen function to persist agent's last_seen timestamp ([b43279d](https://github.com/jm33-m0/emp3r0r/commit/b43279d121a20db0175b1d843b75cac4810e885d))
* Remove traditional port mapping relay functionality and associated commands ([91f10b8](https://github.com/jm33-m0/emp3r0r/commit/91f10b8b6a16cc363064648de48358914cf675fa))
* replace h2conn with websocket for operator message tunnel connections ([27156f4](https://github.com/jm33-m0/emp3r0r/commit/27156f4cef371e12be15032c389e9b8e7453dcde))
* Revamp C2 protocol to be CBOR-based, protocol-agnostic, compatible with pluggable C2 transport. ([7c5fe3f](https://github.com/jm33-m0/emp3r0r/commit/7c5fe3f2a9eaf0ede3337732a85c1b3887bb96c7))


### Bug Fixes

* `generate` should never assume boolean flags as `true` when flags are omitted ([91c0f9e](https://github.com/jm33-m0/emp3r0r/commit/91c0f9e3bb3f5461104c26bd8d47cec2ad9fa0b6))
* `get` fails to parse token ([fef3449](https://github.com/jm33-m0/emp3r0r/commit/fef3449a0d00f7bfb552de4eb5bbcedffd18de34))
* agent's last_seen timestamp incorrect ([6b58aa6](https://github.com/jm33-m0/emp3r0r/commit/6b58aa68c17972da8e22b4fa5c130d7e2d1b571d))
* agentdb should support parallel operations ([247ebe2](https://github.com/jm33-m0/emp3r0r/commit/247ebe24c9659a71fbda1309bd293e81ed1aea9a))
* check container reports `None` for containers ([817a337](https://github.com/jm33-m0/emp3r0r/commit/817a3370c7b6521226a6e5ff296a4ff2d44b002b))
* enhance container detection logic and improve tests for `CheckContainer` ([d433d06](https://github.com/jm33-m0/emp3r0r/commit/d433d06684fe67176535beebe4d329433b660c33))
* http c2 checkin error ([f2287c5](https://github.com/jm33-m0/emp3r0r/commit/f2287c576f8809b51b31eccc2548ab728f4c1ff1))
* http transport shown as unknown ([c5c3720](https://github.com/jm33-m0/emp3r0r/commit/c5c3720fe836c459ede5dd9a87a8572e6e0d9dfc))
* improve encryption performance ([f0d68dc](https://github.com/jm33-m0/emp3r0r/commit/f0d68dcd0da4414564a09a8b8d1da373331b862d))
* migrate operator-c2 connection to websocket ([3de57a1](https://github.com/jm33-m0/emp3r0r/commit/3de57a1d7da3d69582dc5acd1ee7ec896ab67bae))
* optimize C2 transport performance with direct stream handling, buffered I/O, and improved polling efficiency ([2bede39](https://github.com/jm33-m0/emp3r0r/commit/2bede3906a323b25aebc06683d046b2f659bfc71))
* race condition in gossip implementation ([65e30b6](https://github.com/jm33-m0/emp3r0r/commit/65e30b6d8eb565d918952ce94757ac6a6720d626))
* relaying stream based FTP to operator ([8e6bd10](https://github.com/jm33-m0/emp3r0r/commit/8e6bd1024c7165ce61c8a7be8f034c050a74819b))
* shellcode stager fails to build on Kali ([e43cc8c](https://github.com/jm33-m0/emp3r0r/commit/e43cc8c1b2330dc48ad81489076698d32cb2c8d3))

## [3.22.1](https://github.com/jm33-m0/emp3r0r/compare/v3.22.0...v3.22.1) (2026-02-25)


### Bug Fixes

* Authenticate agents using header UUID and implement session hijacking prevention checks. ([f1d4f1f](https://github.com/jm33-m0/emp3r0r/commit/f1d4f1fc3312b10bf6cc8850e2ba21bb172494ae))
* generalize p2p transport and add mTLS transport as default ([b666bca](https://github.com/jm33-m0/emp3r0r/commit/b666bca6858370927fb7fef7e56facde1afa53db))

## [3.22.0](https://github.com/jm33-m0/emp3r0r/compare/v3.21.4...v3.22.0) (2026-02-24)


### Features

* add `Ping` opcode and method for mesh gateway reachability checks. ([d028e19](https://github.com/jm33-m0/emp3r0r/commit/d028e1905a2a889822237ff863db692c053de81d))
* Add mesh gateway liveness monitoring and automatic C2 client re-initialization when the gateway dies. ([36b7925](https://github.com/jm33-m0/emp3r0r/commit/36b7925154816930b8030f4c6de903af75df17fb))
* enhance mesh resilience and stealth by randomizing sleep intervals, improving `TakeASnap` robustness, and adding periodic gossip bootstrap retry. ([cb2e9ca](https://github.com/jm33-m0/emp3r0r/commit/cb2e9ca541b662ac5af6e98de3ce2accf4d954e4))
* Implement C2-assisted mesh peer discovery and self-healing for agents. ([7f96743](https://github.com/jm33-m0/emp3r0r/commit/7f96743b729b1fd7c058bed1eacca4f98c65b94f))
* implement mesh networking with token-based authentication and Trust On First Use (TOFU) agent key pinning, replacing proxychain broadcast. ([10e2e01](https://github.com/jm33-m0/emp3r0r/commit/10e2e01faaab502a23269ce282d6db96e0f7a9b6))


### Bug Fixes

* implement early rate limiting in the check-in handler to prevent DoS and remove debug key content logging. ([8126fea](https://github.com/jm33-m0/emp3r0r/commit/8126fea7f5467fcfdc04cf49a4ead8b8637ea242))
* introduce early rate-limiting for agent check-ins to prevent log flooding and remove debug logging. ([9d5cba8](https://github.com/jm33-m0/emp3r0r/commit/9d5cba8fec4a2de4942e0bf81a04d65772fcd6cc))

## [3.21.4](https://github.com/jm33-m0/emp3r0r/compare/v3.21.3...v3.21.4) (2026-02-16)


### Bug Fixes

* add decompression size limit to copyWithDecompressedLimit and corresponding tests ([58acb2b](https://github.com/jm33-m0/emp3r0r/commit/58acb2b0acea0717a7f421ae1282229eddfe397f))
* sanitize agent metadata and logging outputs to prevent injection vulnerabilities ([97c0a1d](https://github.com/jm33-m0/emp3r0r/commit/97c0a1dddafe120cb0df87eb270ab3a7da70ff11))
* update dependencies ([eba8d9d](https://github.com/jm33-m0/emp3r0r/commit/eba8d9de716bc9d7b63b5df63c38024b15bf08cc))

## [3.21.3](https://github.com/jm33-m0/emp3r0r/compare/v3.21.2...v3.21.3) (2026-02-13)


### Bug Fixes

* add response size limit for job caching in handleMessageTunnel ([3f70f4c](https://github.com/jm33-m0/emp3r0r/commit/3f70f4c5a6d23f081b193225987237d198b2f29f))
* harden agent check-in handling ([c9c2719](https://github.com/jm33-m0/emp3r0r/commit/c9c271973edd34141016a72ae09e72c76308ed67))
* quote path names in FS commands ([f03011f](https://github.com/jm33-m0/emp3r0r/commit/f03011fc7dac9637728ca236f6f6984d0a91f04f))

## [3.21.2](https://github.com/jm33-m0/emp3r0r/compare/v3.21.1...v3.21.2) (2026-02-13)


### Bug Fixes

* enhance malleable C2 configuration handling ([353e758](https://github.com/jm33-m0/emp3r0r/commit/353e758eba95e4e9b234d2916b3cb165cd486d4f))
* enhance TOFU logic ([be88616](https://github.com/jm33-m0/emp3r0r/commit/be88616d63a175688bc703fbd9324a17638d27a7))
* implement agent authentication at HTTP level to ensure all requests are authorized ([f4541d0](https://github.com/jm33-m0/emp3r0r/commit/f4541d055c2c63810b9e0e0852694f8d85bc44f5))
* lingering portfwd sessions after agent disconnection ([09c83b8](https://github.com/jm33-m0/emp3r0r/commit/09c83b8f8c569d86d436d047004858c01fcaec40))
* racing in checkin ([23f9798](https://github.com/jm33-m0/emp3r0r/commit/23f97982a49655638fd370e60feffc6d0f9255d7))
* replace map-based concurrency with sync.Map for improved thread safety and performance. ([ea4d074](https://github.com/jm33-m0/emp3r0r/commit/ea4d074f081dac6293f3aec38f01def5f08d5af5))
* some API paths are not malleable ([98654f8](https://github.com/jm33-m0/emp3r0r/commit/98654f882f4901df1edb987cbe68025a78e8dd4e))

## [3.21.1](https://github.com/jm33-m0/emp3r0r/compare/v3.21.0...v3.21.1) (2026-02-12)


### Bug Fixes

* introduce `shortID` as agent identifier and remove unsafe use of untrusted agent metadata in tmux UI code ([3d2e553](https://github.com/jm33-m0/emp3r0r/commit/3d2e553291d1b0e255d3d1810d56605049b5c371))
* sanitize agent data and quote command arguments to prevent injection. ([0cd64e4](https://github.com/jm33-m0/emp3r0r/commit/0cd64e4a26e7839a9a54bca3d756a665fcb7fda0))

## [3.21.0](https://github.com/jm33-m0/emp3r0r/compare/v3.20.2...v3.21.0) (2026-02-11)


### Features

* implement agent key rotation, persistent agent database, and ephemeral agent keys for enhanced security. ([884ba38](https://github.com/jm33-m0/emp3r0r/commit/884ba388d85a09ce0fcb7641230f811d8b167161))
* implement Perfect Forward Secrecy (PFS) for C2 communication and refine proxy chain configuration logic. ([471b41d](https://github.com/jm33-m0/emp3r0r/commit/471b41de29e5fa588f95f492e21ccb8f08ae4841))
* implement seed injection via FD3 for persistent agent identity and refactor stager's main loop and ELF loading. ([77552f3](https://github.com/jm33-m0/emp3r0r/commit/77552f3ffd64eaaab2f0a55bf6a3437c070d9299))


### Bug Fixes

* agent should sleep instead of exiting when `--stager` is not given ([c76b35b](https://github.com/jm33-m0/emp3r0r/commit/c76b35b8556c8027bcd9e1a8f9fa981c7073df98))
* data race ([56704f3](https://github.com/jm33-m0/emp3r0r/commit/56704f348ff2be2451e33ddf42e52dbaa7dd75e4))
* handshake not handled properly ([b43f3d7](https://github.com/jm33-m0/emp3r0r/commit/b43f3d778277a57f929c44b0f81fd79697e89df0))

## [3.20.2](https://github.com/jm33-m0/emp3r0r/compare/v3.20.1...v3.20.2) (2026-02-09)


### Bug Fixes

* `0` in agent tag, invalid `shortID` ([3242f22](https://github.com/jm33-m0/emp3r0r/commit/3242f2299c481942118f6272f3ef2342992f3cdc))
* agents should be kicked offline when there's no active operator ([c69c1b6](https://github.com/jm33-m0/emp3r0r/commit/c69c1b6fce27666b4a2755274b12702bf79710c8))
* do not require "active agent" for local modules ([633981e](https://github.com/jm33-m0/emp3r0r/commit/633981e1c1356e518d60f2861bbe319d937940ea))
* preflight fails after resuming from suspension ([ccb846a](https://github.com/jm33-m0/emp3r0r/commit/ccb846af3e4344445fbf0c1fd45867195ead8c75))
* Refactor shellcode stager to restart agents by exiting and re-forking with configurable sleep intervals. ([afc63d8](https://github.com/jm33-m0/emp3r0r/commit/afc63d8254ea639d8a6a1fa811cafa169c222209))

## [3.20.1](https://github.com/jm33-m0/emp3r0r/compare/v3.20.0...v3.20.1) (2026-02-08)


### Bug Fixes

* suppress non-fileless OPSEC warning for local modules. ([4b07229](https://github.com/jm33-m0/emp3r0r/commit/4b07229c7b2191c8e7a3218b61ae7cb101ef6941))
* version number unknown when installed with `install.sh` ([7e9e3c3](https://github.com/jm33-m0/emp3r0r/commit/7e9e3c378623d8866f06566e7761ae5fc6500f68))

## [3.20.0](https://github.com/jm33-m0/emp3r0r/compare/v3.19.4...v3.20.0) (2026-02-08)


### Features

* Add OPSEC warnings for various agent operations and module characteristics. ([98ee175](https://github.com/jm33-m0/emp3r0r/commit/98ee175f3418e0246ba6622dd21455e24817b041))
* Remove C2 self-update functionality, stop uploading release assets in CI, and update the install script to build from source. ([6581c67](https://github.com/jm33-m0/emp3r0r/commit/6581c679f8495da9b5b63a572fe8903a2a25d2a2))

## [3.19.4](https://github.com/jm33-m0/emp3r0r/compare/v3.19.3...v3.19.4) (2026-02-08)


### Bug Fixes

* data race in proxy server ([7dcdc4a](https://github.com/jm33-m0/emp3r0r/commit/7dcdc4acb4a8fbf77dcc74cbdd189901a91c543f))
* implement panic recovery with stack trace logging across agent modules. ([d1b079f](https://github.com/jm33-m0/emp3r0r/commit/d1b079f061e849a326198f9b9e6b116a750e3d84))
* Improve SOCKS5 proxy lifecycle management with nil checks, re-initialization logic, and a dedicated test. ([a363d98](https://github.com/jm33-m0/emp3r0r/commit/a363d984e64c72d35be5e0eb7f736e62bc6f2dd6))
* prevent concurrent operator connections as it's not supported ([503eb62](https://github.com/jm33-m0/emp3r0r/commit/503eb626af6a7136f929b2cee752ca889cd09ce6))

## [3.19.3](https://github.com/jm33-m0/emp3r0r/compare/v3.19.2...v3.19.3) (2026-02-06)


### Bug Fixes

* improve agent robustness ([481e847](https://github.com/jm33-m0/emp3r0r/commit/481e847f6888b434476a1dcd1cd7325c904cbda3))

## [3.19.2](https://github.com/jm33-m0/emp3r0r/compare/v3.19.1...v3.19.2) (2026-02-06)


### Bug Fixes

* `sysinfo` crash ([4c2f605](https://github.com/jm33-m0/emp3r0r/commit/4c2f60556f5c0194284d5afce64bf783fb03241a))
* empty `Name` in `stat` ([5f8ecae](https://github.com/jm33-m0/emp3r0r/commit/5f8ecae612decbb96a4505167ea8c70ed937b375))

## [3.19.1](https://github.com/jm33-m0/emp3r0r/compare/v3.19.0...v3.19.1) (2026-02-06)


### Bug Fixes

* `stat` result display ([b892854](https://github.com/jm33-m0/emp3r0r/commit/b892854779a32919a1399ed6e0fb0eb568f370e7))
* add newline after `Latency` output ([c89e1b0](https://github.com/jm33-m0/emp3r0r/commit/c89e1b00dab552bb43b9f28924771db5bf3cd64d))
* data race in unused code ([a4653bd](https://github.com/jm33-m0/emp3r0r/commit/a4653bdaa9088f521861a87080454157dcfe7be0))
* enhance `sysinfo`, `ls`, `ps`, and `stat` commands to send and receive CBOR-encoded binary data. ([7cfc3f7](https://github.com/jm33-m0/emp3r0r/commit/7cfc3f73a2f899b3a51901d1d0abd9865d7b89bb))
* malformed response from `!stat` ([cb82383](https://github.com/jm33-m0/emp3r0r/commit/cb82383e34f545d21551d8b5587f93a3e20a82e2))
* remote path auto-completion ([69ad74f](https://github.com/jm33-m0/emp3r0r/commit/69ad74fbe505939682aac879b2617f3e08bb5cf9))
* remove `screenshot` ([d97b6f1](https://github.com/jm33-m0/emp3r0r/commit/d97b6f108d8544bb804bd160b81c916a9ab674bd))
* remove excessive logging ([8e8a506](https://github.com/jm33-m0/emp3r0r/commit/8e8a506e014cd2b24ea51c0bfc1c8e411ff02aa6))
* sanitize agent responses further ([25fee57](https://github.com/jm33-m0/emp3r0r/commit/25fee57862b689a6c26c32cae5630491ef56765d))

## [3.19.0](https://github.com/jm33-m0/emp3r0r/compare/v3.18.1...v3.19.0) (2026-02-06)


### Features

* add agent last seen and RTT tracking to tmux status bar ([9666349](https://github.com/jm33-m0/emp3r0r/commit/966634958d150e80012bbf3f8f12b6d24de8ae78))
* enhance tmux UI with dynamic agent/C2 status, adaptive layout, and improved pane management. ([7321b2f](https://github.com/jm33-m0/emp3r0r/commit/7321b2fd04f29355b0c380b6a00f015477d24bdc))
* Implement intelligent operator routing in the dispatcher, directing direct agent requests to the primary operator ([529d385](https://github.com/jm33-m0/emp3r0r/commit/529d3855c4a410acebe07ce693792576152e5842))
* Switch operator-server communication and agent data serialization from JSON to CBOR, and refine agent last seen timestamp updates. ([2057082](https://github.com/jm33-m0/emp3r0r/commit/20570829acd91e5d5dafd7d0b1ff5840161bbf9e))
* unify tmux UI style ([691c8a5](https://github.com/jm33-m0/emp3r0r/commit/691c8a585a9d3f674375fd2244e1b6b1d7d5e3f7))


### Bug Fixes

* add background to tmux status-right ([3ee5fa0](https://github.com/jm33-m0/emp3r0r/commit/3ee5fa0d08a4d602fc7cee435076663762b29aca))
* config tarball permission error ([a45ee42](https://github.com/jm33-m0/emp3r0r/commit/a45ee424e20468a8f504c17f1625fe628064980f))
* Enable multi-operator proxying in C2 dispatcher and add a new complete workflow test. ([73f9a0d](https://github.com/jm33-m0/emp3r0r/commit/73f9a0df2f6bcaab49f8e585a0aca9a3f59220a7))
* improve config tarball filtering by excluding directories and reduce WgFileServer startup log spam. ([78100b5](https://github.com/jm33-m0/emp3r0r/commit/78100b5deb5ad241d9c38bd5d80100e2664bf7a3))
* respect command flags when using `generate` ([5472211](https://github.com/jm33-m0/emp3r0r/commit/5472211ba4e9523f13c2cd3fc1c9855223fa2905))

## [3.18.1](https://github.com/jm33-m0/emp3r0r/compare/v3.18.0...v3.18.1) (2026-02-04)


### Bug Fixes

* accidental C2 contact in `preflight` check ([1b448e5](https://github.com/jm33-m0/emp3r0r/commit/1b448e5cbbd1a794cceab33c4fff6a32459e12fa))

## [3.18.0](https://github.com/jm33-m0/emp3r0r/compare/v3.17.1...v3.18.0) (2026-02-04)


### Features

* **C2 protocol revamp:** implement preflight checks and global encryption for C2 communications. ([6adafa5](https://github.com/jm33-m0/emp3r0r/commit/6adafa501af5073c283d069dc89231151f1ea974))
* enable preflight by default, improve agent generation, and enhance server context management for KCP. ([f8b42f2](https://github.com/jm33-m0/emp3r0r/commit/f8b42f2da9bbba6015a8f85b3a1a2805f569e454))


### Bug Fixes

* enhance COFF loader with relocation overflow checks, `SHF_ALLOC` validation, and strip debug information from module compilation. ([58fbfd5](https://github.com/jm33-m0/emp3r0r/commit/58fbfd5d457597d12b2423e9463afa98756828c0))
* Improve operator stability by adding panic recovery to critical functions, removing a duplicate proxy flag, optimizing module copying, and increasing stager test retries. ([4ff5d03](https://github.com/jm33-m0/emp3r0r/commit/4ff5d039dac1f8df1b020ab9bfe68eed4e1deadf))

## [3.17.1](https://github.com/jm33-m0/emp3r0r/compare/v3.17.0...v3.17.1) (2026-02-03)


### Bug Fixes

* Migrate module invocation serialization to CBOR ([d799247](https://github.com/jm33-m0/emp3r0r/commit/d7992471b207cb5b570711ff97a5fef63c838d5b))

## [3.17.0](https://github.com/jm33-m0/emp3r0r/compare/v3.16.2...v3.17.0) (2026-02-02)


### Features

* **C2 protocol revamp:** Implement agent identity with TOFU keys and platform-specific machine IDs ([a54bb23](https://github.com/jm33-m0/emp3r0r/commit/a54bb231c075e5da1c5c79ec7d89bf3a2cbc0608))


### Bug Fixes

* strip ANSI escape codes from agent output before printing to avoid unexpected behavior ([1528ca2](https://github.com/jm33-m0/emp3r0r/commit/1528ca2b4c7510bf0b358b728591d136f79fec3f))

## [3.16.2](https://github.com/jm33-m0/emp3r0r/compare/v3.16.1...v3.16.2) (2026-01-30)


### Bug Fixes

* adjust build script for static-pie builds, improved memory sealing. ([88aca84](https://github.com/jm33-m0/emp3r0r/commit/88aca8415332e033cb1046204af02d3e87270eee))

## [3.16.1](https://github.com/jm33-m0/emp3r0r/compare/v3.16.0...v3.16.1) (2026-01-30)


### Bug Fixes

* introduce stager mode for agents, to properly enforcing sleep mask ([3bf97dd](https://github.com/jm33-m0/emp3r0r/commit/3bf97ddad2cf9445b87ad5cdef3712d745f0c0df))
* modify util.TakeASnap to accept a forceSleep argument so it doesn't kill the agent after checking in ([c13425b](https://github.com/jm33-m0/emp3r0r/commit/c13425b20476e774dec0960f13531f224877ffa6))
* remove dead code and speed up agent ([ed3b914](https://github.com/jm33-m0/emp3r0r/commit/ed3b9148597f5c3ab5ee90d663fcd606c1197c6a))
* reset agent check-in status on reconnect and adjust random sleep intervals. ([96e16ce](https://github.com/jm33-m0/emp3r0r/commit/96e16cec9da4deacbfd7d5ee43b09a910d736a14))

## [3.16.0](https://github.com/jm33-m0/emp3r0r/compare/v3.15.1...v3.16.0) (2026-01-30)


### Features

* Add PIE (ET_DYN) ELF loading with relocation support and module stomping capabilities. ([c011cf1](https://github.com/jm33-m0/emp3r0r/commit/c011cf165a788c8e6cb8f00658681b4ebd2783b6))
* configurable library stomping for intermediate stage loading. ([8bf778d](https://github.com/jm33-m0/emp3r0r/commit/8bf778d055b892e9c2acbdc087a6e5f59717a755))
* Enable PIE builds for Linux agents ([c3c4f7f](https://github.com/jm33-m0/emp3r0r/commit/c3c4f7fd16a0384ea8e9130e4d8da750f4930b36))
* Enhance ELF loader to stomp system libraries for temporary execution and restore original mappings. ([cd7fb66](https://github.com/jm33-m0/emp3r0r/commit/cd7fb66a56578912377371e2ea2897c09dc8b822))
* implement agent self-suspension and stager-managed shared memory execution with process resumption. ([d76afe6](https://github.com/jm33-m0/emp3r0r/commit/d76afe6faf2a142f44d52eec5a893eaad21c342d))
* Implement periodic XOR-based payload rotation to obfuscate the stager while idle. ([105d95d](https://github.com/jm33-m0/emp3r0r/commit/105d95d40de1457ec392cd9fae20c7ed8e153b82))
* minimize stager logic by removing unneeded code after downloading ([f6b4f77](https://github.com/jm33-m0/emp3r0r/commit/f6b4f772857f7fdd2488f2308c82910b82f61e0f))


### Bug Fixes

* `generate` fails to patch agent with correct config from `emp3r0r.json` ([ec19251](https://github.com/jm33-m0/emp3r0r/commit/ec19251c53addc7cb7b87760ac7dbc7f946dbe8b))
* server routing ([c138725](https://github.com/jm33-m0/emp3r0r/commit/c1387258509f91d8b92b17271c5b02271adada50))

## [3.15.1](https://github.com/jm33-m0/emp3r0r/compare/v3.15.0...v3.15.1) (2026-01-27)


### Bug Fixes

* enhance agent identification and authentication by adding AgentUUIDSig to messages and verifying it on the C2. ([5e67ee0](https://github.com/jm33-m0/emp3r0r/commit/5e67ee0873204dd1048eeed420bad787a5941e71))

## [3.15.0](https://github.com/jm33-m0/emp3r0r/compare/v3.14.1...v3.15.0) (2026-01-27)


### Features

* `sysinfo` command ([ec82079](https://github.com/jm33-m0/emp3r0r/commit/ec820799f6cba39466124e75c20014d59fc8871e))
* a "hello world" Linux BOF module for reference ([fdead6e](https://github.com/jm33-m0/emp3r0r/commit/fdead6e76623261187cd22bb03c8f3551c29b341))
* add helper functions to aid syscall-based Linux BOF development ([b0388df](https://github.com/jm33-m0/emp3r0r/commit/b0388dfaee6bd4d16beff275fcd7e9ae20f71633))
* Add syscall-based Linux BOF module to list file handles for a given process ID. ([9a50b4a](https://github.com/jm33-m0/emp3r0r/commit/9a50b4ae6b13c4217c30bb3e3476ec478f2aa817))
* Implement malleable C2 with configurable paths, user-agents, data padding, and jitter, replacing the fixed transport string and simplify handshake. ([5b2b091](https://github.com/jm33-m0/emp3r0r/commit/5b2b09111510da64a3da2b496853b0d13486ed12))


### Bug Fixes

* Add handshake prefix mismatch detection and warnings to agent and server, and include a corresponding test. ([4e1929b](https://github.com/jm33-m0/emp3r0r/commit/4e1929b6d3a79049627246fcef09a4926ded6c7d))
* checkin issue with random URL path ([5a4bd4a](https://github.com/jm33-m0/emp3r0r/commit/5a4bd4ad8c4c71f0e1b8845bedde54320bff31fb))
* command has to be sent twice ([3960529](https://github.com/jm33-m0/emp3r0r/commit/39605293c4e15dddf986172082b0f3fb6a4fe7c8))
* data race ([6ec3e19](https://github.com/jm33-m0/emp3r0r/commit/6ec3e190bd2b60cb8a0f835af49c90aebdf26b72))
* generate a unique UUID for each agent config to avoid duplicated checkin error ([2555eda](https://github.com/jm33-m0/emp3r0r/commit/2555edae22d0bdc43fbc03221b1954ee846c77c4))
* improve robustness of Linux BOF loader ([e214611](https://github.com/jm33-m0/emp3r0r/commit/e214611f5161d10ffaeddbe0996550e617a8da74))
* including operator wg key in example commands to improve UX ([0ac63a6](https://github.com/jm33-m0/emp3r0r/commit/0ac63a68ef89fa0dd5453eddbfdb514274ba4ebc))
* optimise handshake and checkin logic ([fe85d8a](https://github.com/jm33-m0/emp3r0r/commit/fe85d8a43af5db9c3dfd872ee724fc0620f70f1d))
* sign agent UUIDs ([c6f1dfa](https://github.com/jm33-m0/emp3r0r/commit/c6f1dfa1a48dac5a7860f99e8b39889c796ac058))
* unify the use agent UUID for primary identification and message routing. ([4a55d9f](https://github.com/jm33-m0/emp3r0r/commit/4a55d9f409d52044a911598d5c6218bb4cfe0ead))

## [3.14.1](https://github.com/jm33-m0/emp3r0r/compare/v3.14.0...v3.14.1) (2026-01-26)


### Bug Fixes

* build linux agents with `CGO` when possible ([c0d9146](https://github.com/jm33-m0/emp3r0r/commit/c0d9146d5f4cea0cd253589f06bf9f59669bb0ef))
* enhance dynamic ELF loading with relocation support and refined memory mapping in shellcode stager ([e89834d](https://github.com/jm33-m0/emp3r0r/commit/e89834d8e927cd7c73f046ead9eabeb97fd7b0d2))
* enhance ELF loader compatibility by improving auxv setup, relocation handling ([73a264a](https://github.com/jm33-m0/emp3r0r/commit/73a264af2b58800899544f96f3ed5f75d1c9ff98))
* ensure `_start` is placed in the `.init` section and included in the stager shellcode binary. ([08967b7](https://github.com/jm33-m0/emp3r0r/commit/08967b7a59d165b657dc29e1079f09041bdaec52))
* extend ELF loader auxiliary vector with AT_PLATFORM, AT_SECURE, and persistent AT_RANDOM. ([3bf3e5d](https://github.com/jm33-m0/emp3r0r/commit/3bf3e5dc3b50152576f0d17640b8615d20a84e4d))

## [3.14.0](https://github.com/jm33-m0/emp3r0r/compare/v3.13.2...v3.14.0) (2026-01-25)


### Features

* Implement in-memory ELF execution with PTY support and streamline agent operations by removing dedicated agent root, PID file, and socket-based liveness checks. ([c528a94](https://github.com/jm33-m0/emp3r0r/commit/c528a94330a633a5738b13218956d171ef653340))


### Bug Fixes

* add retry logic to config download and WireGuard file server startup, alongside a new test for config download retries. ([2776b2e](https://github.com/jm33-m0/emp3r0r/commit/2776b2e8f6e7c22e42087e9c306f2ac4ee1d5a53))
* auto-completion for memory backed file system ([35455fd](https://github.com/jm33-m0/emp3r0r/commit/35455fd6a208e88c593e7577448d21c15be6c3db))
* clean up bettercap, elvish, and go_lpe modules along with the go-winio dependency. ([4f9fab5](https://github.com/jm33-m0/emp3r0r/commit/4f9fab5591dd0a175fb94f56b34db22616305bef))
* Implement agent-side file decryption command and refine `mem://` path descriptions for clarity. ([345ea1c](https://github.com/jm33-m0/emp3r0r/commit/345ea1c7dc4c5e13fa3c39cca700c901c7496b6e))
* introduce `netutil.JoinURL` for robust and consistent URL construction throughout the agent. ([38404ae](https://github.com/jm33-m0/emp3r0r/commit/38404ae5cca9892845018e43d778dee8d4b405a7))
* refactor memory-backed file system with `mem://` prefix for agent file storage and operations. ([72d5026](https://github.com/jm33-m0/emp3r0r/commit/72d5026ba213f03cc823d31ff10bde24f218fc1d))
* simplify agent logging ([80d2f3c](https://github.com/jm33-m0/emp3r0r/commit/80d2f3cddf4d79b6f7d2ad58db8f5746718d1ae3))
* simplify module handling by enforcing in-memory execution and removing on-disk support. ([6494d33](https://github.com/jm33-m0/emp3r0r/commit/6494d33a7638e1670ad052af84f8939f48b8355a))
* use the current process name for in-memory ELF execution. ([e41d0aa](https://github.com/jm33-m0/emp3r0r/commit/e41d0aa84e02c4c08218bc763c84fa1a1ee58169))

## [3.13.2](https://github.com/jm33-m0/emp3r0r/compare/v3.13.1...v3.13.2) (2026-01-20)


### Bug Fixes

* Improve path sanitization in `SecureLocalPath` to correctly handle Windows paths and apply robust path processing to file transfers. ([3c0c0ca](https://github.com/jm33-m0/emp3r0r/commit/3c0c0ca0beb0394fb4478402ec7d62e0434a11fd))

## [3.13.1](https://github.com/jm33-m0/emp3r0r/compare/v3.13.0...v3.13.1) (2026-01-20)


### Bug Fixes

* sanitize path names in archive extraction and P2P file serving. ([a793882](https://github.com/jm33-m0/emp3r0r/commit/a7938824d9ba4d270594b7e38d7b3a3fa8db9868))

## [3.13.0](https://github.com/jm33-m0/emp3r0r/compare/v3.12.0...v3.13.0) (2026-01-20)


### Features

* add memory-backed file storage and configurable storage strategies for agent files, including C2 commands and tests. ([34d8aeb](https://github.com/jm33-m0/emp3r0r/commit/34d8aeb9a96164c6b09b34588bb892174463241c))
* implement in-memory file storage with unified encryption, dynamic sizing, and special handling for executables. ([9e48a52](https://github.com/jm33-m0/emp3r0r/commit/9e48a528942ede40f2a296f564edea6810ab270c))
* implement transparent file encryption for agent-side file operations. ([c258a4a](https://github.com/jm33-m0/emp3r0r/commit/c258a4a42517f7a180385ff2dc94a81fd46c900e))


### Bug Fixes

* implement agent UUID signature verification during check-in and message tunnel hello. ([c8d0db2](https://github.com/jm33-m0/emp3r0r/commit/c8d0db249085dab746579e7f749b4072a669aa67))
* improve RandInt security by using crypto/rand.Int with math/big. ([a60eed0](https://github.com/jm33-m0/emp3r0r/commit/a60eed0706026effcdc1b9d3bc47b3e20de9c46b))
* introduce `!sysinfo` command for comprehensive system details and optimize agent startup with minimal info collection. ([b0e0d6c](https://github.com/jm33-m0/emp3r0r/commit/b0e0d6c74738da694a9c16d5fdcbbf9d0e6665e8))
* relocate Shadowsocks server initialization to the proxychain module. only run it on demand. ([bd99fc1](https://github.com/jm33-m0/emp3r0r/commit/bd99fc1bd0b45af9efebb89e2e944a5b970cbfe6))
* remove injector, persistence, vaccine modules. BOF modules planned. ([58d6a1e](https://github.com/jm33-m0/emp3r0r/commit/58d6a1e841fe1f4592e5a4b6c7f216ac29799c73))
* remove noisy agent upgrade command and its associated functionality. ([d889590](https://github.com/jm33-m0/emp3r0r/commit/d889590e9326c6fd6bc279cc32aeae5e1145bfe1))
* remove vaccine, injector, and persistence modules along with their associated files and configurations. ([61d8b34](https://github.com/jm33-m0/emp3r0r/commit/61d8b34311ab4763eaa94ea3768826e12e6ffd26))

## [3.12.0](https://github.com/jm33-m0/emp3r0r/compare/v3.11.1...v3.12.0) (2026-01-18)


### Features

* add Linux BOF loader support with tests and argument handling ([01e76ab](https://github.com/jm33-m0/emp3r0r/commit/01e76abfccc486546a213dbb34a6dbd7839a89ce))

## [3.11.1](https://github.com/jm33-m0/emp3r0r/compare/v3.11.0...v3.11.1) (2026-01-12)


### Bug Fixes

* replace HandShakes map with sync.Map for concurrent access ([5661133](https://github.com/jm33-m0/emp3r0r/commit/56611331072d4fb584c0009d01d63e589f0c3f0e))

## [3.11.0](https://github.com/jm33-m0/emp3r0r/compare/v3.10.3...v3.11.0) (2026-01-12)


### Features

* add `process_list_handles` COFF module for testing ([538eca8](https://github.com/jm33-m0/emp3r0r/commit/538eca89af26fa16edf8d4b6763e7ac0f83caec9))
* add COFF module support ([1524961](https://github.com/jm33-m0/emp3r0r/commit/1524961f115ed39233c83a84e337adf19d061a51))
* refactor module configuration and invocation handling ([55277dc](https://github.com/jm33-m0/emp3r0r/commit/55277dc5e84c92258b81d3cec3df4ef43ce95afa))


### Bug Fixes

* enhance COFF value normalization to support additional integer types and improve test coverage ([22ca47b](https://github.com/jm33-m0/emp3r0r/commit/22ca47b646941cd7a8a997aac27bb984dbb8ae52))
* handle panic in `runCOFFModule` to improve stability ([0e6f368](https://github.com/jm33-m0/emp3r0r/commit/0e6f3688159893124ab7421fca23325c80f088f0))
* improve agent config extraction logic to handle raw bytes and legacy padded blobs ([26ab5e6](https://github.com/jm33-m0/emp3r0r/commit/26ab5e64475a9cb9e31ae5826ce5166fc0ab7466))
* optimize hello message acknowledgment logic in MsgTunneler ([c069335](https://github.com/jm33-m0/emp3r0r/commit/c0693357279073631d8e5f8a690d065f8d4da586))
* update COFF value normalization to include prefixes for types ([576b625](https://github.com/jm33-m0/emp3r0r/commit/576b62548014a5c4711a005f3587a26603e09a5b))
* update Windows build support with conditional GUI flag so `debug` mode can work ([58aa91c](https://github.com/jm33-m0/emp3r0r/commit/58aa91c8ceb02fa27148b65a8857662b33418322))

## [3.10.3](https://github.com/jm33-m0/emp3r0r/compare/v3.10.2...v3.10.3) (2026-01-05)


### Bug Fixes

* bump version ([d66b9c8](https://github.com/jm33-m0/emp3r0r/commit/d66b9c89d8a4394531d041d9d005ee1ee39e0b5d))

## [3.10.2](https://github.com/jm33-m0/emp3r0r/compare/v3.10.1...v3.10.2) (2026-01-04)


### Bug Fixes

* **config:** enhance CCAddress handling for Tor and KCP configurations, add comprehensive tests ([723a2c2](https://github.com/jm33-m0/emp3r0r/commit/723a2c20c782c1cbce0a5a29da287e392154ef5b))
* **config:** implement default values for missing critical fields and add tests for config flow ([c8ebd85](https://github.com/jm33-m0/emp3r0r/commit/c8ebd85d9dad17a97218ba6bdff951701869d1df))
* **config:** Refactor configuration management to use CBOR format ([0814d66](https://github.com/jm33-m0/emp3r0r/commit/0814d66e18ee86fef0a8c2b54f265fb6d793bf32))
* enhance JSON config handling with safe extraction methods and add tests ([23a7ee1](https://github.com/jm33-m0/emp3r0r/commit/23a7ee10fefacf1b0438ed565df788f67ef6a5da))
* **ftp:** switch from JSON to CBOR for file stat handling and add corresponding test ([1417c21](https://github.com/jm33-m0/emp3r0r/commit/1417c21f5f44f7754aec562f94fdaa0347cdfeeb))
* **operator:** switch JSON decoder to CBOR in msgTunHandler and add CBOR decoding tests ([8febb75](https://github.com/jm33-m0/emp3r0r/commit/8febb754ae0cf4c118300f3aaeb802f9125d442e))
* switch to CBOR to avoid JSON key strings ([79c6738](https://github.com/jm33-m0/emp3r0r/commit/79c6738fd1f26b408709cc9efe5840a2716ecb82))
* **tls:** TLS configuration for C2 agent server and add tests ([26e1f90](https://github.com/jm33-m0/emp3r0r/commit/26e1f90cd29a9065ec57c0b59de1d5ca7bf2771b))
* update configuration keys in module to use new naming conventions ([a5ef670](https://github.com/jm33-m0/emp3r0r/commit/a5ef670e2458d433ce5845a66bce660f16ba5e26))

## [3.10.1](https://github.com/jm33-m0/emp3r0r/compare/v3.10.0...v3.10.1) (2026-01-04)


### Bug Fixes

* improve agent existence checks and message handling ([2b5ca49](https://github.com/jm33-m0/emp3r0r/commit/2b5ca498659bc6ac3a8883c9ddd39c3288fb8988))
* remove identifiable strings from agent code base ([e63b3de](https://github.com/jm33-m0/emp3r0r/commit/e63b3dec88299c3ad0b434c9f4b526ea90665819))
* sanitise strings ([4dde815](https://github.com/jm33-m0/emp3r0r/commit/4dde8157ad7e7e5308afe0f2ac60e0865a608f90))
* unexport functions for garble ([b311c96](https://github.com/jm33-m0/emp3r0r/commit/b311c96d0a0053407721b5566ca2bdce053ffdaa))

## [3.10.0](https://github.com/jm33-m0/emp3r0r/compare/v3.9.6...v3.10.0) (2026-01-04)


### Features

* update build command to use garble ([ff14c16](https://github.com/jm33-m0/emp3r0r/commit/ff14c16fd69e117aee779a5e7460582d4cf4c486))

## [3.9.6](https://github.com/jm33-m0/emp3r0r/compare/v3.9.5...v3.9.6) (2026-01-04)


### Bug Fixes

* correct RandInt parameter validation and ensure proper range ([7c4c0bf](https://github.com/jm33-m0/emp3r0r/commit/7c4c0bf1cda295171058d86d785a3f7b86c24547))

## [3.9.5](https://github.com/jm33-m0/emp3r0r/compare/v3.9.4...v3.9.5) (2026-01-04)


### Bug Fixes

* improve last handshake management in handleMessageTunnel ([a7bcb42](https://github.com/jm33-m0/emp3r0r/commit/a7bcb429693ca3222311a99d8c0b792b6c989555))

## [3.9.4](https://github.com/jm33-m0/emp3r0r/compare/v3.9.3...v3.9.4) (2026-01-03)


### Bug Fixes

* enhance Socks5Proxy implementation with listener management and synchronization ([cb2047b](https://github.com/jm33-m0/emp3r0r/commit/cb2047bbc4d8b74530f5a91ad6a01b81be2e13cd))

## [3.9.3](https://github.com/jm33-m0/emp3r0r/compare/v3.9.2...v3.9.3) (2026-01-03)


### Bug Fixes

* replace standard log package with custom logging package to eliminate logging strings in agent ([cae377b](https://github.com/jm33-m0/emp3r0r/commit/cae377b97c7d3d49f4b28381f4d48ee75f0f153c))

## [3.9.2](https://github.com/jm33-m0/emp3r0r/compare/v3.9.1...v3.9.2) (2026-01-03)


### Bug Fixes

* data race found in tests ([9db1f78](https://github.com/jm33-m0/emp3r0r/commit/9db1f78ef4fa5da8793b954a6beff6599a0176b1))

## [3.9.1](https://github.com/jm33-m0/emp3r0r/compare/v3.9.0...v3.9.1) (2026-01-01)


### Bug Fixes

* enhance ELF loading security by implementing header stomping and W^X enforcement ([7eeb293](https://github.com/jm33-m0/emp3r0r/commit/7eeb293b640f7a5afbc269ed7132cdbcfdcbd10a))
* implement sleep mask in shellcode stager and enhance process management in payload execution ([5fa1a83](https://github.com/jm33-m0/emp3r0r/commit/5fa1a8381660b2df9890326d5074ed498de18472))
* improve ELF loading security by refining header stomping to target magic bytes ([af33292](https://github.com/jm33-m0/emp3r0r/commit/af33292947e888035a024237f6d34dd4870f6cb5))
* optimise shellcode size ([048ec00](https://github.com/jm33-m0/emp3r0r/commit/048ec0077b8c8905a7696593150419ffdc3d699a))

## [3.9.0](https://github.com/jm33-m0/emp3r0r/compare/v3.8.1...v3.9.0) (2025-12-31)


### Features

* enhance proxy broadcasting with time-based validation and dynamic payloads ([4e97253](https://github.com/jm33-m0/emp3r0r/commit/4e97253d15237a6ea8e7c911a58de1d1a294af77))
* implement mutex for managing reverse connections in SSH proxy ([43bb247](https://github.com/jm33-m0/emp3r0r/commit/43bb247c58a7f9287451e46b1380915128804019))


### Bug Fixes

* always start proxychain when C2 is accessible ([799ec89](https://github.com/jm33-m0/emp3r0r/commit/799ec89907b68e8cf0ec04aebdfde3d639e481af))
* enhance README with new features for APT-grade connectivity and automatic P2P mesh networking ([8817614](https://github.com/jm33-m0/emp3r0r/commit/8817614f0b1df787223070daae7b03156b0ed3ef))
* enhance tag validation in BroadcastServer to include future time slot ([1176e51](https://github.com/jm33-m0/emp3r0r/commit/1176e51f82a315038c865eb7a5f7c3e7599a5380))
* improve proxy handling in BroadcastServer to ensure Shadowsocks is restarted if not working ([d69ec1f](https://github.com/jm33-m0/emp3r0r/commit/d69ec1fdbeacb1d6f59ec070086b6c71cdfa1866))
* make sure shadowsocks is started before validating the broadcasted proxy ([49ba075](https://github.com/jm33-m0/emp3r0r/commit/49ba0752b0b5e153497502bbb4724617c7b1ee15))
* optimize connectivity check in BroadcastServer to reduce log spam when no reverse proxy is connected ([59446ee](https://github.com/jm33-m0/emp3r0r/commit/59446ee788ff88a6a04bd34c29aa6d71398db6b8))
* proxychain is disabled even when `--proxychain` is specified ([f46ce3c](https://github.com/jm33-m0/emp3r0r/commit/f46ce3c5d8d4cca4d8776a5c34a7017caa2dba77))
* update subproject commit reference in emp3r0r.wiki ([329de86](https://github.com/jm33-m0/emp3r0r/commit/329de86fb91da519fb6b97e666a15bb363a30913))

## [3.8.1](https://github.com/jm33-m0/emp3r0r/compare/v3.8.0...v3.8.1) (2025-12-14)


### Bug Fixes

* replace memset with _get_rand for secure memory wiping in elf_load ([e8d1064](https://github.com/jm33-m0/emp3r0r/commit/e8d1064bcbfa5da2aaeacbc9f3c22472bb7561dc))

## [3.8.0](https://github.com/jm33-m0/emp3r0r/compare/v3.7.4...v3.8.0) (2025-12-14)


### Features

* sRDI-like stager ([ff8fcd6](https://github.com/jm33-m0/emp3r0r/commit/ff8fcd6f7563af1ed322394414d17df7e91f0f96))


### Bug Fixes

* disable damonisation to accomodate shellcode and libc stagers ([21de9b3](https://github.com/jm33-m0/emp3r0r/commit/21de9b3ba15af95e975b0153f957dfd610ab0eba))
* ensure build flags can be passed on to `make` ([3de8a46](https://github.com/jm33-m0/emp3r0r/commit/3de8a467003d03a6ddaa68e2dcb563c14bb5af0b))
* update jump_start function to use correct register and improve memory management in malloc and free ([2045f66](https://github.com/jm33-m0/emp3r0r/commit/2045f6689b30601be758331ed8a839cf4bd8d564))

## [3.7.4](https://github.com/jm33-m0/emp3r0r/compare/v3.7.3...v3.7.4) (2025-12-14)


### Bug Fixes

* add ReadIdleTimeout and PingTimeout to HTTP/2 transport for improved connection handling ([e5efd88](https://github.com/jm33-m0/emp3r0r/commit/e5efd8885a82aa0ef2ce0769492ba42ffeb94d24))
* remove read timeout from message tunnel handler, it shouldn't disconnect just because of inactivity ([e39b35f](https://github.com/jm33-m0/emp3r0r/commit/e39b35fb393dafd6346ee0356e5011ea0f35dca7))

## [3.7.3](https://github.com/jm33-m0/emp3r0r/compare/v3.7.2...v3.7.3) (2025-12-13)


### Bug Fixes

* data loss during transmission in UDP stager ([540a477](https://github.com/jm33-m0/emp3r0r/commit/540a4771950cff9d572273f78bbb9fcdd054afd0))
* wipe ELF header in memory if it's in the segment ([b200021](https://github.com/jm33-m0/emp3r0r/commit/b200021178f06360c0143e2d888efa1ef4c16aff))

## [3.7.2](https://github.com/jm33-m0/emp3r0r/compare/v3.7.1...v3.7.2) (2025-12-12)


### Bug Fixes

* add timeout to HTTP client and requests for improved reliability ([dcfc8b7](https://github.com/jm33-m0/emp3r0r/commit/dcfc8b736268bba2b3a20a78010f2762eaebe033))
* implement exponential backoff for agent list refresh and message tunnel connection ([3de26b6](https://github.com/jm33-m0/emp3r0r/commit/3de26b671545ee2fc9733ec08f523c03579adc22))
* increase message channel buffer and implement read timeout for message tunnel ([bda78e5](https://github.com/jm33-m0/emp3r0r/commit/bda78e5b7408a4a0997e0d00cab3f01b55f261ec))

## [3.7.1](https://github.com/jm33-m0/emp3r0r/compare/v3.7.0...v3.7.1) (2025-12-12)


### Bug Fixes

* remove unnecessary rwx when mapping stack ([77126cb](https://github.com/jm33-m0/emp3r0r/commit/77126cbc84634f35d825dd13fc8e4ed3aba1ad68))

## [3.7.0](https://github.com/jm33-m0/emp3r0r/compare/v3.6.0...v3.7.0) (2025-12-12)


### Features

* implement TCP and UDP listener support and enhance download functionality ([c6ff3cc](https://github.com/jm33-m0/emp3r0r/commit/c6ff3ccc42375304660990819522fa5b977aa45e))
* implement XOR encoding for configuration strings and enhance security ([e78c2c6](https://github.com/jm33-m0/emp3r0r/commit/e78c2c67f926d150ad8586bb9faa0508d51690ef))


### Bug Fixes

* enhance stager configuration to support multiple listener types and update documentation ([7ec4fe0](https://github.com/jm33-m0/emp3r0r/commit/7ec4fe0494275719ccd4315776ba89a9148ce0e0))
* replace /dev/urandom with getrandom() syscall for improved randomness retrieval ([e2c9fa9](https://github.com/jm33-m0/emp3r0r/commit/e2c9fa9d7e6dcac4e1a2edf99e895405c6caae16))
* streamline agent and stager code by removing unused persistence logic and enhancing debug error handling ([ada195a](https://github.com/jm33-m0/emp3r0r/commit/ada195a9b79ab2f81da5a00bfbdc3bebdf5878a1))

## [3.6.0](https://github.com/jm33-m0/emp3r0r/compare/v3.5.1...v3.6.0) (2025-12-12)


### Features

* build Linux stager as executable ([2b8c404](https://github.com/jm33-m0/emp3r0r/commit/2b8c40450f6af41f26cf9b47d79efa91442dc690))
* use linux stager as orchestrator and ensure emp3r0r agent payload stay encrypted in memory when idle ([013d95c](https://github.com/jm33-m0/emp3r0r/commit/013d95cfc7f558c5a56d8bd7eb84a0cc11df0b48))


### Bug Fixes

* ensure conditional c2 check happens before anything else ([347818e](https://github.com/jm33-m0/emp3r0r/commit/347818e20e8da03d6cf4f664cf08c0e532ba420a))
* garbage charaters being printed in tmux ([3ebdbb7](https://github.com/jm33-m0/emp3r0r/commit/3ebdbb76bac0644ffa5129f3db73ddbb74a7b4a6))
* improve conditionalC2FailNotify to ensure it only acts when started by a stager ([7d43afc](https://github.com/jm33-m0/emp3r0r/commit/7d43afc64b642b72007a5610b0b296c1eb9a48dd))
* inconsistency in wg/mtls operator connections ([dda9332](https://github.com/jm33-m0/emp3r0r/commit/dda9332a5ccf13c2c854693ff61b2aa8c4410149))
* update connection error handling to signal parent and exit instead of retrying ([c812887](https://github.com/jm33-m0/emp3r0r/commit/c8128879bedb9da15898c9a4d9347c8ef953543a))
* update DownloadExtractConfig to use client-specific config path when not running as server ([e2a9fc3](https://github.com/jm33-m0/emp3r0r/commit/e2a9fc3f1deafe351020999e337167019a599d25))
* update stager executable build to use musl-gcc with static linking ([1a2cec6](https://github.com/jm33-m0/emp3r0r/commit/1a2cec6f11e696ecd2a7505e3650f09ebb45c9bf))

## [3.5.1](https://github.com/jm33-m0/emp3r0r/compare/v3.5.0...v3.5.1) (2025-12-11)


### Bug Fixes

* downloader file name messed up ([8ba18d6](https://github.com/jm33-m0/emp3r0r/commit/8ba18d65990306e2a399f2619f8d4f6ae2215e12))
* prompt doesn't work, and local modules don't need prompts ([0406a3a](https://github.com/jm33-m0/emp3r0r/commit/0406a3a7c305bde46814a749a58b9ae03b5cb547))

## [3.5.0](https://github.com/jm33-m0/emp3r0r/compare/v3.4.2...v3.5.0) (2025-12-11)


### Features

* add `Fileless` property to modules, warn users if there will be file dropping on the target ([c552e4a](https://github.com/jm33-m0/emp3r0r/commit/c552e4ad98399f01e4d5271e5a2418331f0afe67))
* remove `AgentRoot` auto-creation ([eeddd07](https://github.com/jm33-m0/emp3r0r/commit/eeddd0726e643e9d6bce74d18d403d4f5027e7d6))
* unify file operations in agent for future anti-detection features ([ebdf490](https://github.com/jm33-m0/emp3r0r/commit/ebdf490a078854c798803fa90e96add1a7378c7f))


### Bug Fixes

* change file name suffix for better stealth ([3231f3d](https://github.com/jm33-m0/emp3r0r/commit/3231f3deef7dde081eb9be28f1e97b842686ea6c))
* copy new builder script when packaging ([7df846b](https://github.com/jm33-m0/emp3r0r/commit/7df846b95bdee2cfea4fbf1584c7f316333a32f6))
* improve launcher UX ([7dc08c4](https://github.com/jm33-m0/emp3r0r/commit/7dc08c485131f1060fe768b901d6f583d76d0c2a))
* refactor `emp3r0r` script to separate builder and launcher ([e681e0d](https://github.com/jm33-m0/emp3r0r/commit/e681e0d088c367e848acc9a6359928a4341f5224))
* refactor `screenshot` to make it a module ([05c4bde](https://github.com/jm33-m0/emp3r0r/commit/05c4bde3e9d5badff10906a46457b93cc163352b))
* some OPSEC improvements for the Linux stager ([df5ef29](https://github.com/jm33-m0/emp3r0r/commit/df5ef29aabaf00dcb517bba7e0c81665b7041f18))
* update deps ([0d6c93c](https://github.com/jm33-m0/emp3r0r/commit/0d6c93ceec5190b1ceb99df41d5a90151946cd3d))

## [3.4.2](https://github.com/jm33-m0/emp3r0r/compare/v3.4.1...v3.4.2) (2025-06-19)


### Bug Fixes

* enhance logging messages for server startup with success indicators ([f26796d](https://github.com/jm33-m0/emp3r0r/commit/f26796d232862ac333d426687e9d9f7347eeae45))
* ensure tmux title truncation to 10 characters ([d5e819b](https://github.com/jm33-m0/emp3r0r/commit/d5e819bf708cd59771ae4456a2a863e11357397e))

## [3.4.1](https://github.com/jm33-m0/emp3r0r/compare/v3.4.0...v3.4.1) (2025-06-18)


### Bug Fixes

* add target_path option to elf_patch command for custom library loading location ([dc2b009](https://github.com/jm33-m0/emp3r0r/commit/dc2b009ecd4c1b807d7f575ddba286479e663fdd))
* copy timestamps from ELF file to SO file in ElfPatcher function ([4b6fdb8](https://github.com/jm33-m0/emp3r0r/commit/4b6fdb8eddea662aaf7a1a6c62214089036c7c51))

## [3.4.0](https://github.com/jm33-m0/emp3r0r/compare/v3.3.2...v3.4.0) (2025-06-17)


### Features

* add bind address option for port forwarding sessions, closes [#476](https://github.com/jm33-m0/emp3r0r/issues/476) ([c4374aa](https://github.com/jm33-m0/emp3r0r/commit/c4374aaf170faa1988dcd3bd9583c118349d485a))

## [3.3.2](https://github.com/jm33-m0/emp3r0r/compare/v3.3.1...v3.3.2) (2025-06-16)


### Bug Fixes

* add `!elf_patch` command to patch ELF files and load shared libraries, replacing `get_persistence` ([bf113f3](https://github.com/jm33-m0/emp3r0r/commit/bf113f38188a5b944b401ac062b432da3be48803))

## [3.3.1](https://github.com/jm33-m0/emp3r0r/compare/v3.3.0...v3.3.1) (2025-06-14)


### Bug Fixes

* clarify error message for missing C2 server IP in WireGuard connection ([0dcf091](https://github.com/jm33-m0/emp3r0r/commit/0dcf091a5704547f3eee86a25f489520b380b2a9))
* do not validate upload response ([d06922a](https://github.com/jm33-m0/emp3r0r/commit/d06922ab29aecd453b29ab1b4a201ab1d9545dde))
* remove unused dependencies and simplify line wrapping functionality ([71db5e3](https://github.com/jm33-m0/emp3r0r/commit/71db5e346b8040001b2c12144248015aaa856262))
* **server:** add command generation for client connections and improve usage instructions ([c5437c2](https://github.com/jm33-m0/emp3r0r/commit/c5437c2bfb53e1ca6de31c90a90e424cab336f02))
* simplify table rendering and add reset layout command ([ca5c066](https://github.com/jm33-m0/emp3r0r/commit/ca5c0669a6e469cbcd2d669e2af050379c5c16d8))
* **tmux:** add pane layout reset functionality and improve pane size constraints ([a9b8c23](https://github.com/jm33-m0/emp3r0r/commit/a9b8c23b8e1bcda367d2a8f7a31b1c30894bdc09))
* update carapace dependency and remove obsolete references ([bfcf031](https://github.com/jm33-m0/emp3r0r/commit/bfcf0319ebb7205e7c0b4ab8a9f9eada9aa5c43e))
* update command formatting for client connection commands and improve readability ([679b312](https://github.com/jm33-m0/emp3r0r/commit/679b312b7cd57e36122d6e8f31bfd9a4651f4b73))

## [3.3.0](https://github.com/jm33-m0/emp3r0r/compare/v3.2.2...v3.3.0) (2025-06-13)


### Features

* **generate:** enhance payload type descriptions for CGO support [#473](https://github.com/jm33-m0/emp3r0r/issues/473) ([fdb6d33](https://github.com/jm33-m0/emp3r0r/commit/fdb6d33f692370c47f53660da941db2304c2b4be))
* **kill:** enhance process killing functionality with improved error handling and support for multiple PIDs [#468](https://github.com/jm33-m0/emp3r0r/issues/468) ([ddf0560](https://github.com/jm33-m0/emp3r0r/commit/ddf05607bc250ff5e3a1be4da0a3d055cbdeb9b7))
* **release:** update permissions and enhance upload script with response handling ([6feaaff](https://github.com/jm33-m0/emp3r0r/commit/6feaaff18d5800f7641243418c8e28289697f32c))


### Bug Fixes

* 468 ([36d0457](https://github.com/jm33-m0/emp3r0r/commit/36d045786c1f11feea9d3e91300062f613676847))
* **moduleCmd:** improve error handling for ActiveModule and command execution [#474](https://github.com/jm33-m0/emp3r0r/issues/474) ([06c0c5e](https://github.com/jm33-m0/emp3r0r/commit/06c0c5e65a2e4a2f4b9b02edc7a42c708252f27f))

## [3.2.2](https://github.com/jm33-m0/emp3r0r/compare/v3.2.1...v3.2.2) (2025-03-12)


### Bug Fixes

* update deps ([cfaac67](https://github.com/jm33-m0/emp3r0r/commit/cfaac675bde3aca7e46b4c113d0d3e64b3eedbe0))

## [3.2.1](https://github.com/jm33-m0/emp3r0r/compare/v3.2.0...v3.2.1) (2025-03-06)


### Bug Fixes

* upgrade `github.com/jm33-m0/arc` to `v2` ([3a12a5d](https://github.com/jm33-m0/emp3r0r/commit/3a12a5d376fc470daf6220669a097aa4d2093e0b))

## [3.2.0](https://github.com/jm33-m0/emp3r0r/compare/v3.1.4...v3.2.0) (2025-03-06)


### Features

* set up auto-completion during installation ([8d3553a](https://github.com/jm33-m0/emp3r0r/commit/8d3553a521f4773485d42f57dc035654966eb137))
* support multiple operators ([99123f1](https://github.com/jm33-m0/emp3r0r/commit/99123f137c41bb6731790139bbb9fed0d395b7a7))


### Bug Fixes

* `copy_stub` is slow, move it out of `init` ([dc9bc84](https://github.com/jm33-m0/emp3r0r/commit/dc9bc84d5f410d082b0424143e1ad0c9caa3808b))
* unable to get `SUDO_USER` when installing ([743fffe](https://github.com/jm33-m0/emp3r0r/commit/743fffe8fde7b86e7a43339cf20a706cb8a41d30))
* uninstall shell completion files as well ([2e1a7c1](https://github.com/jm33-m0/emp3r0r/commit/2e1a7c12cfdaea180f4ab6b7a7e60c255d75e788))
* UX in starting server ([3408aa7](https://github.com/jm33-m0/emp3r0r/commit/3408aa7001f46eac7e90e0d2055c9d6e271aee3a))
* wg IPs not random ([19684f7](https://github.com/jm33-m0/emp3r0r/commit/19684f7b6e4df8a91143b1784382e6567ecbcdca))

## [3.1.4](https://github.com/jm33-m0/emp3r0r/compare/v3.1.3...v3.1.4) (2025-03-05)


### Bug Fixes

* optimize HTTP2 connections ([91fcd5a](https://github.com/jm33-m0/emp3r0r/commit/91fcd5ac584c4761fb71f650083de8179a7f9fb9))
* simplify agent binary patching ([8f3e9a1](https://github.com/jm33-m0/emp3r0r/commit/8f3e9a1d1438d2fc56403862816cc64a563fe068))

## [3.1.3](https://github.com/jm33-m0/emp3r0r/compare/v3.1.2...v3.1.3) (2025-03-04)


### Bug Fixes

* existing config file causes operator to fail ([4bea0ef](https://github.com/jm33-m0/emp3r0r/commit/4bea0efe074355b3fd5f813625292bf37eb48cbd))
* run jobs in the background to prevent blocking ([317be9c](https://github.com/jm33-m0/emp3r0r/commit/317be9cf63c7c2f4f64369e390204500d6b8182a))
* screenshot ([45d7eaf](https://github.com/jm33-m0/emp3r0r/commit/45d7eafd8375664a3c860ec56dc6163746cfce0e))

## [3.1.2](https://github.com/jm33-m0/emp3r0r/compare/v3.1.1...v3.1.2) (2025-03-04)


### Bug Fixes

* `run_proxy` cmd sender ([1e854c0](https://github.com/jm33-m0/emp3r0r/commit/1e854c088d54705400acd95d7980941965b071db))
* `ssh` shells and port mapping ([4bcd79f](https://github.com/jm33-m0/emp3r0r/commit/4bcd79fb79bb463870b9f076c844524d534d7e40))
* modules should be able to run from operator ([a837e4f](https://github.com/jm33-m0/emp3r0r/commit/a837e4fb7351a3c4d812c74209783ef683b878f2))
* operator needs to pull the latest certs from server every time it runs ([b330ee6](https://github.com/jm33-m0/emp3r0r/commit/b330ee6a9e67f4ebe4b5e306c4f34df91989671e))
* refactor cmd line usage ([84ec8c3](https://github.com/jm33-m0/emp3r0r/commit/84ec8c3314baa5e06b62cf28922d05aac4e32cc0))
* some noticeable latency in agent list refreshing ([c5b4d71](https://github.com/jm33-m0/emp3r0r/commit/c5b4d71ac5b62cee471cd3a2c5c140c31d47e0db))

## [3.1.1](https://github.com/jm33-m0/emp3r0r/compare/v3.1.0...v3.1.1) (2025-03-02)


### Bug Fixes

* `cd` ([1a674e4](https://github.com/jm33-m0/emp3r0r/commit/1a674e40c2a295ca16ff7b4bf308eabec0be6e1f))
* auto-complete agent names ([4280495](https://github.com/jm33-m0/emp3r0r/commit/4280495db6e97c971f3a9be93e4432dbcf1f0e95))
* auto-complete remote dir ([23f3774](https://github.com/jm33-m0/emp3r0r/commit/23f3774a8b852df3cd4a7a32e95382c3cba062d4))
* command sender in `ftp` package ([6d3a96f](https://github.com/jm33-m0/emp3r0r/commit/6d3a96f2ace89e4a995cb8d4adbc164e68802940))
* command time tracking ([030639d](https://github.com/jm33-m0/emp3r0r/commit/030639d45a6ee439a5cad67ec7178d4f78f8c466))
* crash ([4d3df48](https://github.com/jm33-m0/emp3r0r/commit/4d3df48c757415eddf4ae9102340559c3cbfb5ec))
* make sure commands have UUID for tracking ([08b89b0](https://github.com/jm33-m0/emp3r0r/commit/08b89b0b319d079854b05e64ab9231feceec940c))

## [3.1.0](https://github.com/jm33-m0/emp3r0r/compare/v3.0.0...v3.1.0) (2025-03-02)


### Features

* operator can pull config tarball from server via wireguard ([d872e59](https://github.com/jm33-m0/emp3r0r/commit/d872e59a96b24df97d96abf883163672f07ac316))
* wireguard auto-config as operator transport ([27c93ab](https://github.com/jm33-m0/emp3r0r/commit/27c93ab7475a9c302999ae7c48af90b086b28ca0))


### Bug Fixes

* `get` and `put` file transfer features ([5bcb259](https://github.com/jm33-m0/emp3r0r/commit/5bcb259643b7958e0c629c6b886d0bbb0b444480))
* set active agent (WIP) ([01b9840](https://github.com/jm33-m0/emp3r0r/commit/01b98408caae14f9ffb6a527a75ede7f7ca5e227))

## [3.0.0](https://github.com/jm33-m0/emp3r0r/compare/v2.4.3...v3.0.0) (2025-02-28)


### ⚠ BREAKING CHANGES

* separate `core` and `server`, adopting operator-server mode (WIP)

### Features

* assign `cap_net_admin` to `emp3r0r-cc` when installing ([18db26c](https://github.com/jm33-m0/emp3r0r/commit/18db26c4ebb716988fd019d494a31cd81d4404a8))
* relay file transfer requests to operator ([012884e](https://github.com/jm33-m0/emp3r0r/commit/012884e63f23b3d33b6b8f7df2aa6e7a59fa573e))
* relay message tunnel to operator ([eb3ac70](https://github.com/jm33-m0/emp3r0r/commit/eb3ac702b7758175ff26acb33505098c1b2a18df))
* tar config dir for operator to use when server starts ([4c38418](https://github.com/jm33-m0/emp3r0r/commit/4c3841844070ab825dd5ace3f6f6113ca7d60866))
* wireguard operator ([a2016cf](https://github.com/jm33-m0/emp3r0r/commit/a2016cf24f3c00c45704b5a35b886c89e81cde4c))
* wireguard operator management ([8d09db0](https://github.com/jm33-m0/emp3r0r/commit/8d09db09cd6f17ef2fed0051dde9f14bfdcaca5b))
* wireguard-go ([ea73568](https://github.com/jm33-m0/emp3r0r/commit/ea73568e54fc388c4e6fd1954a90e40032cff425))


### Bug Fixes

* `put --dst` auto-complete ([f6e9f5a](https://github.com/jm33-m0/emp3r0r/commit/f6e9f5a0bf0e59741b5f5cda7fbcd77046bcddbd))
* critical bug: `emp3r0r.json` gets overwritten every time `cc` starts ([8259507](https://github.com/jm33-m0/emp3r0r/commit/825950737b5a90a029d7ce97cb9a1d4a3e15f701))
* do not log if run as agent ([6325a67](https://github.com/jm33-m0/emp3r0r/commit/6325a67597fec882832350694432beb2cc415c62))
* search `c:\` when run as priviliged user ([4cc1dc0](https://github.com/jm33-m0/emp3r0r/commit/4cc1dc0e8546be469f1eaf21efcc28937a4b3f15))
* simplify ssh c2 relay ([f280459](https://github.com/jm33-m0/emp3r0r/commit/f28045920152b7dab28d2ea2c0dc7eddf7580289))
* unify server response to unauthorized requests ([1146adc](https://github.com/jm33-m0/emp3r0r/commit/1146adcd634946a48e5371dcbb7f4810dc040094))


### Code Refactoring

* separate `core` and `server`, adopting operator-server mode (WIP) ([d4d52b1](https://github.com/jm33-m0/emp3r0r/commit/d4d52b1372122fd6bf9847349f09ddf8c2ef1de5))
