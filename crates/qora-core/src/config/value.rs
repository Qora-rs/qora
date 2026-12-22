//! Dynamic configuration value used for middleware options and labels.
//!
//! Values come from YAML configuration files or from hierarchical Docker
//! labels. Scalar label strings are coerced on demand while deserializing, and
//! comma-separated strings are accepted where a sequence is expected.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde::Deserialize;

use super::parse_bool;

#[derive(Debug, Clone, Default, PartialEq)]
pub enum ConfigValue {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Seq(Vec<ConfigValue>),
    Map(BTreeMap<String, ConfigValue>),
}

impl ConfigValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::String(value) => Some(parse_bool(value)),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(value) => Some(*value),
            Self::Int(value) => u64::try_from(*value).ok(),
            Self::String(value) => value.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Uint(value) => i64::try_from(*value).ok(),
            Self::String(value) => value.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        match self {
            Self::Map(map) => map.get(key),
            _ => None,
        }
    }

    pub fn map(entries: impl IntoIterator<Item = (impl Into<String>, ConfigValue)>) -> Self {
        Self::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    pub fn seq(values: impl IntoIterator<Item = impl Into<ConfigValue>>) -> Self {
        Self::Seq(values.into_iter().map(Into::into).collect())
    }

    pub fn to_label_string(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(value) => Some(value.to_string()),
            Self::Int(value) => Some(value.to_string()),
            Self::Uint(value) => Some(value.to_string()),
            Self::Float(value) => Some(value.to_string()),
            Self::String(value) => Some(value.clone()),
            Self::Seq(_) | Self::Map(_) => None,
        }
    }
}

impl From<&str> for ConfigValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl From<String> for ConfigValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for ConfigValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for ConfigValue {
    fn from(value: i64) -> Self {
        if value >= 0 {
            Self::Uint(value as u64)
        } else {
            Self::Int(value)
        }
    }
}

impl From<u64> for ConfigValue {
    fn from(value: u64) -> Self {
        Self::Uint(value)
    }
}

impl From<usize> for ConfigValue {
    fn from(value: usize) -> Self {
        Self::Uint(value as u64)
    }
}

impl From<u32> for ConfigValue {
    fn from(value: u32) -> Self {
        Self::Uint(u64::from(value))
    }
}

impl From<f64> for ConfigValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl Serialize for ConfigValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Int(value) => serializer.serialize_i64(*value),
            Self::Uint(value) => serializer.serialize_u64(*value),
            Self::Float(value) => serializer.serialize_f64(*value),
            Self::String(value) => serializer.serialize_str(value),
            Self::Seq(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Map(map) => {
                let mut output = serializer.serialize_map(Some(map.len()))?;
                for (key, value) in map {
                    output.serialize_entry(key, value)?;
                }
                output.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ConfigValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = ConfigValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a configuration value")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(ConfigValue::Bool(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(if value < 0 {
                    ConfigValue::Int(value)
                } else {
                    ConfigValue::Uint(value as u64)
                })
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(match i64::try_from(value) {
                    Ok(value) => ConfigValue::Int(value),
                    Err(_) => ConfigValue::Uint(value),
                })
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(ConfigValue::Float(value))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ConfigValue::String(value.to_string()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(ConfigValue::String(value))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ConfigValue::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ConfigValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                ConfigValue::deserialize(d)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(ConfigValue::Seq(values))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, ConfigValue>()? {
                    values.insert(key, value);
                }
                Ok(ConfigValue::Map(values))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

#[derive(Debug)]
pub struct ConfigValueError(String);

impl ConfigValueError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ConfigValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigValueError {}

impl de::Error for ConfigValueError {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }
}

fn coerce_bool(value: &ConfigValue) -> Result<bool, ConfigValueError> {
    match value {
        ConfigValue::Bool(value) => Ok(*value),
        ConfigValue::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" | "enabled" => Ok(true),
            "false" | "0" | "no" | "off" | "disabled" => Ok(false),
            other => Err(ConfigValueError::new(format!(
                "expected a boolean, got {other:?}"
            ))),
        },
        other => Err(ConfigValueError::new(format!(
            "expected a boolean, got {other:?}"
        ))),
    }
}

fn coerce_i64(value: &ConfigValue) -> Result<i64, ConfigValueError> {
    match value {
        ConfigValue::Int(value) => Ok(*value),
        ConfigValue::Uint(value) => {
            i64::try_from(*value).map_err(|_| ConfigValueError::new("integer does not fit in i64"))
        }
        ConfigValue::String(text) => text
            .trim()
            .parse()
            .map_err(|_| ConfigValueError::new(format!("expected an integer, got {text:?}"))),
        other => Err(ConfigValueError::new(format!(
            "expected an integer, got {other:?}"
        ))),
    }
}

fn coerce_u64(value: &ConfigValue) -> Result<u64, ConfigValueError> {
    match value {
        ConfigValue::Uint(value) => Ok(*value),
        ConfigValue::Int(value) => u64::try_from(*value)
            .map_err(|_| ConfigValueError::new("expected a non-negative integer")),
        ConfigValue::String(text) => text
            .trim()
            .parse()
            .map_err(|_| ConfigValueError::new(format!("expected an integer, got {text:?}"))),
        other => Err(ConfigValueError::new(format!(
            "expected an integer, got {other:?}"
        ))),
    }
}

fn coerce_f64(value: &ConfigValue) -> Result<f64, ConfigValueError> {
    match value {
        ConfigValue::Float(value) => Ok(*value),
        ConfigValue::Int(value) => Ok(*value as f64),
        ConfigValue::Uint(value) => Ok(*value as f64),
        ConfigValue::String(text) => text
            .trim()
            .parse()
            .map_err(|_| ConfigValueError::new(format!("expected a number, got {text:?}"))),
        other => Err(ConfigValueError::new(format!(
            "expected a number, got {other:?}"
        ))),
    }
}

fn coerce_string(value: ConfigValue) -> Result<String, ConfigValueError> {
    match value {
        ConfigValue::String(value) => Ok(value),
        ConfigValue::Bool(value) => Ok(value.to_string()),
        ConfigValue::Int(value) => Ok(value.to_string()),
        ConfigValue::Uint(value) => Ok(value.to_string()),
        ConfigValue::Float(value) => Ok(value.to_string()),
        other => Err(ConfigValueError::new(format!(
            "expected a string, got {other:?}"
        ))),
    }
}

struct SeqReader {
    iter: std::vec::IntoIter<ConfigValue>,
}

impl<'de> SeqAccess<'de> for SeqReader {
    type Error = ConfigValueError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.iter.next() {
            Some(value) => seed.deserialize(value).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct MapReader {
    iter: std::collections::btree_map::IntoIter<String, ConfigValue>,
    value: Option<ConfigValue>,
}

impl<'de> MapAccess<'de> for MapReader {
    type Error = ConfigValueError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.iter.next() {
            Some((key, value)) => {
                self.value = Some(value);
                seed.deserialize(ConfigValue::String(key)).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let value = self
            .value
            .take()
            .ok_or_else(|| ConfigValueError::new("value requested before key"))?;
        seed.deserialize(value)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct UnitVariant;

impl<'de> VariantAccess<'de> for UnitVariant {
    type Error = ConfigValueError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(ConfigValueError::new(
            "newtype enum variants are not supported",
        ))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ConfigValueError::new(
            "tuple enum variants are not supported",
        ))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ConfigValueError::new(
            "struct enum variants are not supported",
        ))
    }
}

struct UnitEnum {
    variant: String,
}

impl<'de> EnumAccess<'de> for UnitEnum {
    type Error = ConfigValueError;
    type Variant = UnitVariant;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(ConfigValue::String(self.variant))?;
        Ok((variant, UnitVariant))
    }
}

impl<'de> Deserializer<'de> for ConfigValue {
    type Error = ConfigValueError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Null => visitor.visit_unit(),
            Self::Bool(value) => visitor.visit_bool(value),
            Self::Int(value) => visitor.visit_i64(value),
            Self::Uint(value) => visitor.visit_u64(value),
            Self::Float(value) => visitor.visit_f64(value),
            Self::String(value) => visitor.visit_string(value),
            Self::Seq(values) => visitor.visit_seq(SeqReader {
                iter: values.into_iter(),
            }),
            Self::Map(values) => visitor.visit_map(MapReader {
                iter: values.into_iter(),
                value: None,
            }),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_bool(coerce_bool(&self)?)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(coerce_i64(&self)?)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(coerce_i64(&self)?)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(coerce_i64(&self)?)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(coerce_i64(&self)?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(coerce_u64(&self)?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(coerce_u64(&self)?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(coerce_u64(&self)?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(coerce_u64(&self)?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_f64(coerce_f64(&self)?)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_f64(coerce_f64(&self)?)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let value = coerce_string(self)?;
        let mut chars = value.chars();
        match (chars.next(), chars.next()) {
            (Some(value), None) => visitor.visit_char(value),
            _ => Err(ConfigValueError::new("expected a single character")),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_string(coerce_string(self)?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_string(coerce_string(self)?)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::String(value) => visitor.visit_byte_buf(value.into_bytes()),
            Self::Seq(values) => visitor.visit_seq(SeqReader {
                iter: values.into_iter(),
            }),
            other => Err(ConfigValueError::new(format!(
                "expected bytes, got {other:?}"
            ))),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Null => visitor.visit_none(),
            value => visitor.visit_some(value),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Null => visitor.visit_unit(),
            other => Err(ConfigValueError::new(format!(
                "expected null, got {other:?}"
            ))),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Seq(values) => visitor.visit_seq(SeqReader {
                iter: values.into_iter(),
            }),
            Self::String(text) => {
                let values = text
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|value| ConfigValue::String(value.to_string()))
                    .collect::<Vec<_>>();
                visitor.visit_seq(SeqReader {
                    iter: values.into_iter(),
                })
            }
            Self::Map(values) => {
                let mut indexed = Vec::with_capacity(values.len());
                for (key, value) in values {
                    let index = key.parse::<usize>().map_err(|_| {
                        ConfigValueError::new(format!(
                            "expected a sequence or comma-separated string, got map key {key:?}"
                        ))
                    })?;
                    indexed.push((index, value));
                }
                indexed.sort_by_key(|(index, _)| *index);
                visitor.visit_seq(SeqReader {
                    iter: indexed
                        .into_iter()
                        .map(|(_, value)| value)
                        .collect::<Vec<_>>()
                        .into_iter(),
                })
            }
            other => Err(ConfigValueError::new(format!(
                "expected a sequence, got {other:?}"
            ))),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Map(values) => visitor.visit_map(MapReader {
                iter: values.into_iter(),
                value: None,
            }),
            Self::Null => visitor.visit_map(MapReader {
                iter: BTreeMap::new().into_iter(),
                value: None,
            }),
            other => Err(ConfigValueError::new(format!(
                "expected a map, got {other:?}"
            ))),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::String(variant) => visitor.visit_enum(UnitEnum { variant }),
            other => Err(ConfigValueError::new(format!(
                "expected an enum variant string, got {other:?}"
            ))),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }
}

/// Deserialize a typed value from a [`ConfigValue`].
pub fn from_value<T: serde::de::DeserializeOwned>(
    value: ConfigValue,
) -> Result<T, ConfigValueError> {
    T::deserialize(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(default)]
    struct Options {
        enabled: bool,
        level: u32,
        algorithms: Vec<String>,
        headers: BTreeMap<String, String>,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                enabled: true,
                level: 0,
                algorithms: Vec::new(),
                headers: BTreeMap::new(),
            }
        }
    }

    #[test]
    fn coerces_label_strings_and_comma_lists() {
        let value = ConfigValue::map([
            ("enabled", ConfigValue::from("false")),
            ("level", ConfigValue::from("5")),
            ("algorithms", ConfigValue::from("gzip, br")),
            (
                "headers",
                ConfigValue::map([("X-Test", ConfigValue::from("1"))]),
            ),
        ]);
        let options: Options = from_value(value).unwrap();
        assert!(!options.enabled);
        assert_eq!(options.level, 5);
        assert_eq!(options.algorithms, ["gzip", "br"]);
        assert_eq!(options.headers["X-Test"], "1");
    }

    #[test]
    fn indexed_sequence_keys_are_sorted() {
        let value = ConfigValue::map([(
            "algorithms",
            ConfigValue::map([
                ("1", ConfigValue::from("br")),
                ("0", ConfigValue::from("gzip")),
            ]),
        )]);
        let options: Options = from_value(value).unwrap();
        assert_eq!(options.algorithms, ["gzip", "br"]);
    }
}
