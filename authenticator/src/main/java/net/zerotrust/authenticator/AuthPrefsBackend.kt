package net.zerotrust.authenticator

import android.content.SharedPreferences

/**
 * 持久化键值后端抽象，支持 Android SharedPreferences 与纯 JVM 内存单元测试替换。
 */
interface KeyValueBackend {
    fun getString(key: String, defaultValue: String?): String?
    fun putString(key: String, value: String?)
    fun getBoolean(key: String, defaultValue: Boolean): Boolean
    fun putBoolean(key: String, value: Boolean)
    fun getLong(key: String, defaultValue: Long): Long
    fun putLong(key: String, value: Long)
    fun getStringSet(key: String, defaultValue: Set<String>): Set<String>
    fun putStringSet(key: String, value: Set<String>)
    fun remove(key: String)
}

class SharedPreferencesBackend(
    private val prefs: SharedPreferences
) : KeyValueBackend {
    override fun getString(key: String, defaultValue: String?): String? =
        prefs.getString(key, defaultValue)

    override fun putString(key: String, value: String?) {
        prefs.edit().putString(key, value).apply()
    }

    override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
        prefs.getBoolean(key, defaultValue)

    override fun putBoolean(key: String, value: Boolean) {
        prefs.edit().putBoolean(key, value).apply()
    }

    override fun getLong(key: String, defaultValue: Long): Long =
        prefs.getLong(key, defaultValue)

    override fun putLong(key: String, value: Long) {
        prefs.edit().putLong(key, value).apply()
    }

    override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> =
        prefs.getStringSet(key, defaultValue)?.toSet() ?: defaultValue

    override fun putStringSet(key: String, value: Set<String>) {
        prefs.edit().putStringSet(key, value).apply()
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

class InMemoryKeyValueBackend : KeyValueBackend {
    private val values = LinkedHashMap<String, Any?>()

    override fun getString(key: String, defaultValue: String?): String? =
        (values[key] as? String) ?: defaultValue

    override fun putString(key: String, value: String?) {
        if (value == null) values.remove(key) else values[key] = value
    }

    override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
        (values[key] as? Boolean) ?: defaultValue

    override fun putBoolean(key: String, value: Boolean) {
        values[key] = value
    }

    override fun getLong(key: String, defaultValue: Long): Long =
        (values[key] as? Long) ?: defaultValue

    override fun putLong(key: String, value: Long) {
        values[key] = value
    }

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> =
        (values[key] as? Set<String>)?.toSet() ?: defaultValue

    override fun putStringSet(key: String, value: Set<String>) {
        values[key] = value.toSet()
    }

    override fun remove(key: String) {
        values.remove(key)
    }
}
