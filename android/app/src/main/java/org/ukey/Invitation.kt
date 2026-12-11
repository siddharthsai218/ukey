package org.ukey

import org.json.JSONObject

data class Laptop(val host: String, val port: Int, val fingerprint: String, val name: String)
data class Invitation(val laptop: Laptop, val secret: String) {
    companion object {
        fun parse(text: String): Invitation {
            require(text.length in 1..2048)
            val input = org.json.JSONTokener(text)
            val j = input.nextValue() as? JSONObject ?: throw IllegalArgumentException("Invalid invitation")
            require(input.nextClean() == '\u0000')
            require(j.get("v") == 1)
            val fp = (j.get("fp") as String).replace(":", "").lowercase()
            val host = j.get("ip") as String
            val port = j.get("port") as? Int ?: throw IllegalArgumentException("Invalid port")
            val secret = j.get("pin") as String
            val name = j.get("name") as String
            require(fp.matches(Regex("[a-f0-9]{64}")) && secret.matches(Regex("[a-fA-F0-9]{32}")))
            require(host.length in 1..253 && host.matches(Regex("[A-Za-z0-9:.%-]+")) && port in 1..65535)
            require(name.isNotBlank() && name.length <= 128 && name.none { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() })
            return Invitation(Laptop(host, port, fp, name), secret)
        }
    }
}
