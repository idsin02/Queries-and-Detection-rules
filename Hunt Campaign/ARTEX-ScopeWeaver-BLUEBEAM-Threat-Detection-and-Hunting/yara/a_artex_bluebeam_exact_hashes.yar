import "hash"
rule ARTEX_BLUEBEAM_Exact_Hashes
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "Exact MD5/SHA1/SHA256 of files from ARTEX-driven intrusions and BLUEBEAM webshell operations"
        confidence = "high"
        purpose = "Exact-hash matches for reported ARTEX-activity files and BLUEBEAM-operator webshells"
        excluded = "Hashes tagged trusted/NSRL or signed known-distributor"
        fidelity = "High (exact match). Zero FP expected; zero resilience to modification."
    condition:
        filesize < 20MB and
        (
            hash.sha256(0, filesize) == "001eb437c20805fb94e8e7014c019318f0f3186bc0cd2ea3508245aafbf0c248" or
            hash.sha256(0, filesize) == "052b2461d06b3d3b37f52c3ef308a7c204e01c0b293cce08f6694152f859aa9e" or
            hash.sha256(0, filesize) == "54eee4274db92b85e7148d9581224b47f4badd283103661ae173034ae4eb07fd" or
            hash.sha256(0, filesize) == "57a19c552b14da85f478ab0bc09c9613aaa2425395407b6879c111806c801e9f" or
            hash.sha256(0, filesize) == "68218101d6c83cd34c23c9afc7ca2c7fa13a1bc8138481232a9410c5da4a9386" or
            hash.sha256(0, filesize) == "7bf0cb8dfd5073d3b02668991203f6fdc3ef55c8c730e5edd3274be3d32967bd" or
            hash.sha256(0, filesize) == "89ba544dda435fe58382efe215779e9449e101f7f86a7a978d4820c7e39d5818" or
            hash.sha256(0, filesize) == "cc6e2711d9adbcf54db0edb2e35bd58abe3b1cd7b0aeede4e918736b2c71be80" or
            hash.sha256(0, filesize) == "dd47129298e3f478db2f7a8e7a7b54b448cb3095a91c318554f3eacc42496134" or
            hash.sha256(0, filesize) == "e653a824be01baa02de28fed768d25698ecdaed250ca57790c91fe2f3436c5e1" or
            hash.sha256(0, filesize) == "f800cd76f1989cefb186bf5adabd77446e18afd91ce106c9cea69b70c0ceff13" or
            hash.sha256(0, filesize) == "faf8724f348fc4c4f173a0c2354864b6f3989119ebeed815ca3430217e5707f5" or
            hash.md5(0, filesize) == "36cb9b3e7abdc66cf78dabdfbc33c105" or // prod_shell.ps1
            hash.md5(0, filesize) == "16998cbd9b84c2c01283c39b1ec46bb7" or // q_tabs.sql
            hash.md5(0, filesize) == "3f159d0ac03bc46eaab64019b80c8ada" or // gallery_261_Pic.aspx
            hash.md5(0, filesize) == "2adb9db2fd4dd69db2371cfe2cfa88c5" or // gallery_262_Pic.aspx / cmdss.aspx
            hash.md5(0, filesize) == "d1df6ac32001f9c5bb339cf209d18732" or // rgmsr.aspx
            hash.md5(0, filesize) == "1f8919d7e2fbff3ec678934d6d633c37" or // 0b.aspx (BLUEBEAM ASP.NET)
            hash.md5(0, filesize) == "7f7eba684a6b7f50e92514e864407375" or // 0b1.aspx
            hash.md5(0, filesize) == "1662967f2224d6edda52f162ccdee0f5" or // zhaosa.aspx
            hash.md5(0, filesize) == "06508287e5503294d83db16efb5579ec" or // cangma.aspx
            hash.md5(0, filesize) == "472c221c7a03e3d927da66ae0cb35274" or // 0b.php (BLUEBEAM)
            hash.md5(0, filesize) == "bcc90aaf24c6432b13a33510f617807d" or // 0b1.php (BLUEBEAM; seen in both sets)
            hash.md5(0, filesize) == "5ce0d80f4e910f2c6c3d6d502bd2ecec" or // 0b2.php
            hash.md5(0, filesize) == "7eb0f83edf6e13f72fe4b45a70b37866" or // 1.php / 2.php
            hash.md5(0, filesize) == "d48347b55c5ca9c24b6ceba9f2822f6c" or // 3.php uploader
            hash.md5(0, filesize) == "4168aaafde0756e8e0a9b63abb7386bd" or // log.php
            hash.sha1(0, filesize) == "f0be2b7bdb42cb94d5ba5f90322ddfefcfbf82b7" or // z.aspx
            hash.sha1(0, filesize) == "f3f11be4065f3568e4d41c164689de2c5c904225" or // jb.php
            hash.sha1(0, filesize) == "6b78683dc20d492daa90e92492e0253f2ef128ff" or // cangma.php
            hash.sha1(0, filesize) == "05868d25cbbb31476c40c0584c01eea5b9352249" // cmds.php
        )
}
