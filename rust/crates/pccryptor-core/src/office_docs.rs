use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::secure_zip::{SecureZipArchive, ZipError, ZipLimits};

/// Maximum single XML part size accepted by the `CR-003` hardened Office parser (`16 MiB`).
pub const MAX_OFFICE_XML_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative XML bytes parsed across all XML parts of one Office document (`64 MiB`, `EXT-FINAL-01`).
pub const MAX_OFFICE_TOTAL_XML_BYTES: usize = 64 * 1024 * 1024;
/// Maximum XML nodes permitted per parsed Office XML part (`CR-003` `DoS` guard).
pub const MAX_OFFICE_XML_NODES: u32 = 500_000;
/// Maximum cumulative XML nodes permitted across all XML parts of one Office document (`EXT-FINAL-01`).
pub const MAX_OFFICE_TOTAL_XML_NODES: usize = 2_000_000;
/// Maximum XML attributes permitted per parsed Office XML part (`CR-003` `DoS` guard, `KB-06-R5-01`).
pub const MAX_OFFICE_XML_ATTRS: usize = 500_000;
/// Maximum XML element nesting depth permitted per Office XML part (`CR-003` `DoS` guard).
const MAX_OFFICE_XML_DEPTH: usize = 256;
/// Maximum embedded images extracted per document/presentation (`CR-003`).
pub const MAX_OFFICE_IMAGES: usize = 64;
/// Maximum single embedded image payload size (`16 MiB`).
pub const MAX_OFFICE_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative extracted text bytes across an entire `.docx`/`.xlsx`/`.pptx` (`EXT-01`).
pub const MAX_OFFICE_TOTAL_TEXT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum cumulative embedded image payload bytes across an entire document/presentation (`EXT-01`).
pub const MAX_OFFICE_TOTAL_IMAGE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum worksheets parsed from an `.xlsx` workbook.
pub const MAX_XLSX_SHEETS: usize = 128;
/// Maximum rows retained per `.xlsx` worksheet.
pub const MAX_XLSX_ROWS: usize = 20_000;
/// Maximum columns retained per `.xlsx` worksheet.
pub const MAX_XLSX_COLS: usize = 256;
/// Maximum cumulative cells allocated across all `.xlsx` worksheets (`EXT-01`).
pub const MAX_XLSX_TOTAL_CELLS: usize = 500_000;
/// Maximum slides parsed from a `.pptx` presentation.
pub const MAX_PPTX_SLIDES: usize = 500;
/// Maximum text lines retained per `.pptx` slide (`EXT-01`).
pub const MAX_PPTX_LINES_PER_SLIDE: usize = 4_000;
/// Maximum structured blocks extracted from a `.docx` document.
pub const MAX_DOCX_BLOCKS: usize = 50_000;

/// Zeroizing lookup key supporting `O(1)` `&str` `HashMap`/`HashSet` queries without plain `String`.
#[derive(Clone, Eq, PartialEq)]
struct ZeroizingKey(Zeroizing<String>);

impl ZeroizingKey {
    const fn from_zeroizing(s: Zeroizing<String>) -> Self {
        Self(s)
    }

    fn from_ascii_lower(s: &str) -> Self {
        let mut out = Zeroizing::new(String::with_capacity(s.len()));
        for ch in s.chars() {
            out.push(ch.to_ascii_lowercase());
        }
        Self(out)
    }
}

impl Borrow<str> for ZeroizingKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl Hash for ZeroizingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

/// Document-wide cumulative output & XML-parse resource budget enforced BEFORE allocations
/// (`EXT-01`, `EXT-10`, `EXT-FINAL-01`).
struct OfficeBudget {
    text_bytes: usize,
    image_bytes: usize,
    total_images: usize,
    xlsx_cells: usize,
    xml_bytes_parsed: usize,
    xml_nodes_parsed: usize,
}

impl OfficeBudget {
    const fn new() -> Self {
        Self {
            text_bytes: 0,
            image_bytes: 0,
            total_images: 0,
            xlsx_cells: 0,
            xml_bytes_parsed: 0,
            xml_nodes_parsed: 0,
        }
    }

    fn check_xml_bytes(&self, bytes: usize, part: &str) -> Result<(), OfficeError> {
        let next = self.xml_bytes_parsed.saturating_add(bytes);
        if next > MAX_OFFICE_TOTAL_XML_BYTES {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!(
                    "cumulative parsed XML size exceeds {MAX_OFFICE_TOTAL_XML_BYTES} bytes"
                ),
            });
        }
        Ok(())
    }

    fn charge_xml_bytes(&mut self, bytes: usize, part: &str) -> Result<(), OfficeError> {
        self.check_xml_bytes(bytes, part)?;
        self.xml_bytes_parsed = self.xml_bytes_parsed.saturating_add(bytes);
        Ok(())
    }

    fn charge_xml_nodes(&mut self, nodes: usize, part: &str) -> Result<(), OfficeError> {
        let next = self.xml_nodes_parsed.saturating_add(nodes);
        if next > MAX_OFFICE_TOTAL_XML_NODES {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!(
                    "cumulative parsed XML node count exceeds {MAX_OFFICE_TOTAL_XML_NODES}"
                ),
            });
        }
        self.xml_nodes_parsed = next;
        Ok(())
    }

    fn charge_text(&mut self, bytes: usize, part: &str) -> Result<(), OfficeError> {
        let next = self.text_bytes.saturating_add(bytes);
        if next > MAX_OFFICE_TOTAL_TEXT_BYTES {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!(
                    "cumulative extracted text exceeds {MAX_OFFICE_TOTAL_TEXT_BYTES} bytes"
                ),
            });
        }
        self.text_bytes = next;
        Ok(())
    }

    fn charge_xlsx_cells(&mut self, cells: usize, part: &str) -> Result<(), OfficeError> {
        let next = self.xlsx_cells.saturating_add(cells);
        if next > MAX_XLSX_TOTAL_CELLS {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!("cumulative XLSX cell count exceeds {MAX_XLSX_TOTAL_CELLS}"),
            });
        }
        self.xlsx_cells = next;
        Ok(())
    }

    fn check_image(&self, bytes: usize, part: &str) -> Result<(), OfficeError> {
        if bytes > MAX_OFFICE_IMAGE_BYTES {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!("embedded image exceeds {MAX_OFFICE_IMAGE_BYTES} bytes"),
            });
        }
        let next_bytes = self.image_bytes.saturating_add(bytes);
        if next_bytes > MAX_OFFICE_TOTAL_IMAGE_BYTES {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!(
                    "cumulative embedded images exceed {MAX_OFFICE_TOTAL_IMAGE_BYTES} bytes"
                ),
            });
        }
        Ok(())
    }

    fn charge_image(&mut self, bytes: usize, part: &str) -> Result<(), OfficeError> {
        self.check_image(bytes, part)?;
        self.image_bytes = self.image_bytes.saturating_add(bytes);
        self.total_images = self.total_images.saturating_add(1);
        Ok(())
    }
}

/// Errors returned while parsing `.docx`, `.xlsx`, or `.pptx` containers strictly in memory.
#[derive(Debug, Error)]
pub enum OfficeError {
    #[error("ZIP container error: {0}")]
    Zip(#[from] ZipError),

    #[error("required Office XML part missing: '{part}'")]
    MissingPart { part: String },

    #[error("XML part '{part}' rejected by anti-XXE/DTD guard")]
    UnsafeXmlDeclaration { part: String },

    #[error("XML part '{part}' exceeds resource limit: {reason}")]
    ResourceLimitExceeded { part: String, reason: String },

    #[error("XML part '{part}' is not valid UTF-8")]
    InvalidUtf8 { part: String },

    #[error("failed to parse Office XML '{part}': {reason}")]
    XmlParse { part: String, reason: String },
}

impl Drop for OfficeError {
    fn drop(&mut self) {
        match self {
            Self::Zip(_) => {}
            Self::MissingPart { part }
            | Self::UnsafeXmlDeclaration { part }
            | Self::InvalidUtf8 { part } => {
                part.zeroize();
            }
            Self::ResourceLimitExceeded { part, reason } | Self::XmlParse { part, reason } => {
                part.zeroize();
                reason.zeroize();
            }
        }
    }
}

/// Embedded raster image extracted strictly into zeroizing RAM from a `.docx` or `.pptx` archive.
pub struct EmbeddedImage {
    pub name: Zeroizing<String>,
    pub bytes: Zeroizing<Vec<u8>>,
}

impl EmbeddedImage {
    /// Immediately scrubs embedded image filename and bytes from RAM.
    pub fn wipe(&mut self) {
        self.name.zeroize();
        self.name.clear();
        self.bytes.zeroize();
        self.bytes.clear();
    }
}

impl Drop for EmbeddedImage {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Logical block inside a parsed `.docx` document.
pub enum DocxBlock {
    Heading { level: u8, text: Zeroizing<String> },
    Paragraph(Zeroizing<String>),
    ListItem { level: u8, text: Zeroizing<String> },
    Table { rows: Vec<Vec<Zeroizing<String>>> },
}

impl DocxBlock {
    fn wipe(&mut self) {
        match self {
            Self::Heading { text, .. } | Self::Paragraph(text) | Self::ListItem { text, .. } => {
                text.zeroize();
                text.clear();
            }
            Self::Table { rows } => {
                for row in rows.iter_mut() {
                    for cell in row.iter_mut() {
                        cell.zeroize();
                        cell.clear();
                    }
                    row.clear();
                }
                rows.clear();
            }
        }
    }
}

/// Parsed in-memory `.docx` document with zero disk footprint.
pub struct DocxDocument {
    pub blocks: Vec<DocxBlock>,
    pub images: Vec<EmbeddedImage>,
}

impl DocxDocument {
    /// Formats the structured `.docx` content into clean zeroizing UTF-8 text in Russian
    /// (back-compatible wrapper delegating to [`Self::to_formatted_text_for_lang`]).
    #[must_use]
    pub fn to_formatted_text(&self) -> Zeroizing<String> {
        self.to_formatted_text_for_lang(crate::i18n::Lang::Ru)
    }

    /// Formats the structured `.docx` content into clean zeroizing UTF-8 text in `lang`.
    #[must_use]
    pub fn to_formatted_text_for_lang(&self, lang: crate::i18n::Lang) -> Zeroizing<String> {
        let mut exact_cap = 0usize;
        for block in &self.blocks {
            match block {
                DocxBlock::Heading { level, text } => {
                    exact_cap = exact_cap
                        .saturating_add(usize::from((*level).clamp(1, 6)) + 1 + text.len() + 2);
                }
                DocxBlock::Paragraph(text) => {
                    exact_cap = exact_cap.saturating_add(text.len() + 2);
                }
                DocxBlock::ListItem { level, text } => {
                    exact_cap = exact_cap.saturating_add(
                        usize::from((*level).min(8)) * 2 + "• ".len() + text.len() + 1,
                    );
                }
                DocxBlock::Table { rows } => {
                    exact_cap = exact_cap.saturating_add(calc_table_formatted_len(rows) + 1);
                }
            }
        }
        let images_heading = crate::i18n::office_embedded_images_heading(lang);
        let img_word = crate::i18n::office_image_word(lang);
        if !self.images.is_empty() {
            exact_cap = exact_cap.saturating_add(images_heading.len() + 36);
            for img in &self.images {
                exact_cap = exact_cap.saturating_add(img_word.len() + img.name.len() + 64);
            }
        }
        let empty_placeholder = crate::i18n::office_docx_empty_placeholder(lang);
        let cap = exact_cap.max(empty_placeholder.len());
        let mut out = Zeroizing::new(String::with_capacity(cap));
        for block in &self.blocks {
            match block {
                DocxBlock::Heading { level, text } => {
                    let hashes = usize::from((*level).clamp(1, 6));
                    for _ in 0..hashes {
                        out.push('#');
                    }
                    out.push(' ');
                    out.push_str(text);
                    out.push_str("\n\n");
                }
                DocxBlock::Paragraph(text) => {
                    out.push_str(text);
                    out.push_str("\n\n");
                }
                DocxBlock::ListItem { level, text } => {
                    for _ in 0..usize::from((*level).min(8)) {
                        out.push_str("  ");
                    }
                    out.push_str("• ");
                    out.push_str(text);
                    out.push('\n');
                }
                DocxBlock::Table { rows } => {
                    format_table_into(rows, &mut out);
                    out.push('\n');
                }
            }
        }
        if !self.images.is_empty() {
            let _ = writeln!(out, "--- {images_heading} ({}) ---", self.images.len());
            for (idx, img) in self.images.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "[{img_word} #{}: {} ({} {})]",
                    idx + 1,
                    img.name.as_str(),
                    img.bytes.len(),
                    crate::i18n::plural_bytes_for_lang(img.bytes.len(), lang)
                );
            }
        }
        if out.is_empty() {
            out.push_str(empty_placeholder);
        }
        out
    }

    /// Immediately zeroizes all text blocks and embedded image payloads.
    pub fn wipe(&mut self) {
        for block in &mut self.blocks {
            block.wipe();
        }
        self.blocks.clear();
        for img in &mut self.images {
            img.wipe();
        }
        self.images.clear();
    }
}

impl Drop for DocxDocument {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Returns the grammatically correct Russian 3-form plural noun for `"байт"` (`CRT9-L14`).
#[must_use]
pub const fn plural_bytes_ru(count: usize) -> &'static str {
    let mod100 = count % 100;
    if mod100 >= 11 && mod100 <= 14 {
        "байт"
    } else {
        match count % 10 {
            2..=4 => "байта",
            _ => "байт",
        }
    }
}

/// Single worksheet inside an in-memory `.xlsx` workbook.
pub struct XlsxSheet {
    pub name: Zeroizing<String>,
    pub rows: Vec<Vec<Zeroizing<String>>>,
    pub max_cols: usize,
}

impl XlsxSheet {
    /// Immediately scrubs sheet name and all cell text from RAM.
    pub fn wipe(&mut self) {
        self.name.zeroize();
        self.name.clear();
        for row in &mut self.rows {
            for cell in row.iter_mut() {
                cell.zeroize();
                cell.clear();
            }
            row.clear();
        }
        self.rows.clear();
        self.max_cols = 0;
    }
}

impl Drop for XlsxSheet {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Parsed in-memory `.xlsx` workbook (`0` bytes on disk, `0` MS Office).
pub struct XlsxWorkbook {
    pub sheets: Vec<XlsxSheet>,
}

impl XlsxWorkbook {
    /// Immediately scrubs all sheets and cells from RAM.
    pub fn wipe(&mut self) {
        for sheet in &mut self.sheets {
            sheet.wipe();
        }
        self.sheets.clear();
    }
}

impl Drop for XlsxWorkbook {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Single slide inside an in-memory `.pptx` presentation.
pub struct PptxSlide {
    pub index: usize,
    pub title: Zeroizing<String>,
    pub body_lines: Vec<Zeroizing<String>>,
    pub notes: Zeroizing<String>,
    pub images: Vec<EmbeddedImage>,
}

impl PptxSlide {
    /// Formats this slide into zeroizing UTF-8 text in Russian (back-compatible wrapper).
    #[must_use]
    pub fn to_formatted_text(&self, total_slides: usize) -> Zeroizing<String> {
        self.to_formatted_text_for_lang(total_slides, crate::i18n::Lang::Ru)
    }

    /// Formats this slide (title, body bullets, notes, image markers) into zeroizing UTF-8 text in `lang`.
    #[must_use]
    pub fn to_formatted_text_for_lang(
        &self,
        total_slides: usize,
        lang: crate::i18n::Lang,
    ) -> Zeroizing<String> {
        let banner = crate::i18n::office_slide_banner(self.index + 1, total_slides, lang);
        let notes_heading = crate::i18n::office_speaker_notes_heading(lang);
        let slide_imgs_heading = crate::i18n::office_slide_images_heading(lang);
        let img_word = crate::i18n::office_image_word(lang);

        let mut cap = banner.len() + 2;
        if !self.title.is_empty() {
            cap = cap.saturating_add(2 + self.title.len() + 2);
        }
        for line in &self.body_lines {
            cap = cap.saturating_add("• ".len() + line.len() + 1);
        }
        if !self.notes.is_empty() {
            cap = cap.saturating_add(notes_heading.len() + 16 + self.notes.len());
        }
        if !self.images.is_empty() {
            cap = cap.saturating_add(slide_imgs_heading.len() + 36);
            for img in &self.images {
                cap = cap.saturating_add(img_word.len() + img.name.len() + 64);
            }
        }
        let mut out = Zeroizing::new(String::with_capacity(cap));
        let _ = writeln!(out, "{banner}");
        if !self.title.is_empty() {
            out.push_str("# ");
            out.push_str(&self.title);
            out.push_str("\n\n");
        }
        for line in &self.body_lines {
            out.push_str("• ");
            out.push_str(line);
            out.push('\n');
        }
        if !self.notes.is_empty() {
            let _ = writeln!(out, "\n--- {notes_heading} ---");
            out.push_str(&self.notes);
            out.push('\n');
        }
        if !self.images.is_empty() {
            let _ = writeln!(
                out,
                "\n--- {slide_imgs_heading} ({}) ---",
                self.images.len()
            );
            for (idx, img) in self.images.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "[{img_word} #{}: {} ({} {})]",
                    idx + 1,
                    img.name.as_str(),
                    img.bytes.len(),
                    crate::i18n::plural_bytes_for_lang(img.bytes.len(), lang)
                );
            }
        }
        out
    }

    /// Immediately zeroizes slide title, body lines, speaker notes, and embedded images.
    pub fn wipe(&mut self) {
        self.title.zeroize();
        self.title.clear();
        for line in &mut self.body_lines {
            line.zeroize();
            line.clear();
        }
        self.body_lines.clear();
        self.notes.zeroize();
        self.notes.clear();
        for img in &mut self.images {
            img.wipe();
        }
        self.images.clear();
    }
}

impl Drop for PptxSlide {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Parsed in-memory `.pptx` presentation (`0` bytes on disk).
pub struct PptxPresentation {
    pub slides: Vec<PptxSlide>,
}

impl PptxPresentation {
    /// Immediately scrubs all slides, notes, and embedded images from RAM.
    pub fn wipe(&mut self) {
        for slide in &mut self.slides {
            slide.wipe();
        }
        self.slides.clear();
    }
}

impl Drop for PptxPresentation {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Parses a `.docx` container strictly in memory with `CR-003` anti-zip-bomb/zip-slip/XXE guards.
///
/// # Errors
/// Returns [`OfficeError`] on archive, XML, or `CR-003` security violations.
pub fn parse_docx(raw: &[u8]) -> Result<DocxDocument, OfficeError> {
    let archive = SecureZipArchive::parse(raw, ZipLimits::default())?;
    let mut budget = OfficeBudget::new();
    let xml_str = read_xml_part_string(&archive, "word/document.xml", &mut budget)?;
    let doc = parse_xml_hardened(&xml_str, "word/document.xml", &mut budget)?;

    let mut blocks = Vec::new();
    if let Some(body_id) = doc.find_first_element("body") {
        for child_id in doc.children(body_id) {
            if blocks.len() >= MAX_DOCX_BLOCKS {
                break;
            }
            let Some(name) = doc.element_name(child_id) else {
                continue;
            };
            match name {
                "p" => {
                    if let Some(block) =
                        parse_docx_paragraph(&doc, child_id, "word/document.xml", &mut budget)?
                    {
                        blocks.push(block);
                    }
                }
                "tbl" => {
                    let rows = parse_docx_table(&doc, child_id, "word/document.xml", &mut budget)?;
                    if !rows.is_empty() {
                        blocks.push(DocxBlock::Table { rows });
                    }
                }
                _ => {}
            }
        }
    }

    let images = extract_media_images(&archive, "word/media/", &mut budget)?;
    Ok(DocxDocument { blocks, images })
}

/// Parses an `.xlsx` workbook strictly in memory with `CR-003` anti-zip-bomb/zip-slip/XXE guards.
///
/// # Errors
/// Returns [`OfficeError`] on archive, XML, or `CR-003` security violations.
pub fn parse_xlsx(raw: &[u8]) -> Result<XlsxWorkbook, OfficeError> {
    let archive = SecureZipArchive::parse(raw, ZipLimits::default())?;
    let mut budget = OfficeBudget::new();
    let shared_strings = parse_xlsx_shared_strings(&archive, &mut budget)?;
    let rels = parse_relationships_optional(&archive, "xl/_rels/workbook.xml.rels", &mut budget)?;

    let wb_xml = read_xml_part_string(&archive, "xl/workbook.xml", &mut budget)?;
    let wb_doc = parse_xml_hardened(&wb_xml, "xl/workbook.xml", &mut budget)?;

    let mut sheet_specs: Vec<(Zeroizing<String>, Zeroizing<String>)> = Vec::new();
    let mut seen_targets: HashSet<ZeroizingKey> = HashSet::new();
    for node_id in wb_doc.all_elements_named("sheet") {
        if sheet_specs.len() >= MAX_XLSX_SHEETS {
            break;
        }
        let name = wb_doc
            .attr_raw(node_id, "name")
            .map_or_else(|| Zeroizing::new(String::new()), decode_xml_to_zeroizing);
        let rel_id = wb_doc.attr_rel_id(node_id);
        let target = rel_id.and_then(|rid| rels.get(rid)).map_or_else(
            || {
                let mut fallback = Zeroizing::new(String::with_capacity(32));
                let _ = write!(
                    &mut fallback,
                    "xl/worksheets/sheet{}.xml",
                    sheet_specs.len() + 1
                );
                fallback
            },
            |t| resolve_ooxml_path("xl", t),
        );
        if !seen_targets.insert(ZeroizingKey::from_ascii_lower(&target)) {
            continue;
        }
        budget.charge_text(name.len(), "xl/workbook.xml")?;
        sheet_specs.push((name, target));
    }

    let mut sheets = Vec::with_capacity(sheet_specs.len());
    for (name, target_path) in sheet_specs {
        if archive.find_entry_index(&target_path).is_none() {
            continue;
        }
        let sheet = parse_xlsx_sheet(&archive, name, &target_path, &shared_strings, &mut budget)?;
        sheets.push(sheet);
    }

    Ok(XlsxWorkbook { sheets })
}

/// Parses a `.pptx` presentation strictly in memory with `CR-003` anti-zip-bomb/zip-slip/XXE guards.
///
/// # Errors
/// Returns [`OfficeError`] on archive, XML, or `CR-003` security violations.
pub fn parse_pptx(raw: &[u8]) -> Result<PptxPresentation, OfficeError> {
    let archive = SecureZipArchive::parse(raw, ZipLimits::default())?;
    let mut budget = OfficeBudget::new();
    let pres_xml = read_xml_part_string(&archive, "ppt/presentation.xml", &mut budget)?;
    let pres_doc = parse_xml_hardened(&pres_xml, "ppt/presentation.xml", &mut budget)?;
    let pres_rels =
        parse_relationships_optional(&archive, "ppt/_rels/presentation.xml.rels", &mut budget)?;
    let mut seen_images: HashSet<ZeroizingKey> = HashSet::new();
    let mut seen_notes: HashSet<ZeroizingKey> = HashSet::new();

    let slide_paths = collect_pptx_slide_paths(&archive, &pres_doc, &pres_rels);
    let mut slides = Vec::with_capacity(slide_paths.len());

    for (idx, slide_path) in slide_paths.into_iter().take(MAX_PPTX_SLIDES).enumerate() {
        let slide = parse_pptx_slide(
            &archive,
            idx,
            &slide_path,
            &mut budget,
            &mut seen_images,
            &mut seen_notes,
        )?;
        slides.push(slide);
    }

    Ok(PptxPresentation { slides })
}

fn read_xml_part_string(
    archive: &SecureZipArchive<'_>,
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Zeroizing<String>, OfficeError> {
    if let Some(idx) = archive.find_entry_index(part) {
        if let Some(entry) = archive.entries().get(idx) {
            if entry.uncompressed_size > MAX_OFFICE_XML_BYTES as u64 {
                return Err(OfficeError::ResourceLimitExceeded {
                    part: part.to_owned(),
                    reason: format!("XML size exceeds {MAX_OFFICE_XML_BYTES} bytes"),
                });
            }
            let declared = usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX);
            budget.check_xml_bytes(declared, part)?;
        }
    }
    let mut locked = match archive.read_entry_by_name(part) {
        Ok(bytes) => bytes,
        Err(ZipError::EntryNotFound { .. }) => {
            return Err(OfficeError::MissingPart {
                part: part.to_owned(),
            });
        }
        Err(err) => return Err(OfficeError::Zip(err)),
    };
    if locked.len() > MAX_OFFICE_XML_BYTES {
        locked.zeroize_in_place();
        return Err(OfficeError::ResourceLimitExceeded {
            part: part.to_owned(),
            reason: format!("XML size exceeds {MAX_OFFICE_XML_BYTES} bytes"),
        });
    }
    if let Err(err) = budget.charge_xml_bytes(locked.len(), part) {
        locked.zeroize_in_place();
        return Err(err);
    }
    let slice = locked.as_bytes();
    if contains_forbidden_xml_dtd(slice) {
        locked.zeroize_in_place();
        return Err(OfficeError::UnsafeXmlDeclaration {
            part: part.to_owned(),
        });
    }
    let text = std::str::from_utf8(slice).map_err(|_| OfficeError::InvalidUtf8 {
        part: part.to_owned(),
    })?;
    let out = Zeroizing::new(text.to_owned());
    locked.zeroize_in_place();
    Ok(out)
}

fn contains_forbidden_xml_dtd(bytes: &[u8]) -> bool {
    contains_ascii_icase(bytes, b"<!doctype") || contains_ascii_icase(bytes, b"<!entity")
}

fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|win| {
        win.iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

// ============================================================================
// Pure-Rust Zero-Allocation OOXML Parser (`KB-06-R4-02`, zero unzeroized Strings)
// ============================================================================

struct XmlAttr<'a> {
    prefix: Option<&'a str>,
    local_name: &'a str,
    raw_value: &'a str,
}

enum XmlNodeKind<'a> {
    Element {
        local_name: &'a str,
        attrs_start: usize,
        attrs_len: usize,
    },
    Text {
        raw: &'a str,
        is_cdata: bool,
    },
}

struct XmlNode<'a> {
    kind: XmlNodeKind<'a>,
    parent: Option<usize>,
    first_child: Option<usize>,
    last_child: Option<usize>,
    next_sibling: Option<usize>,
}

/// Arena-backed XML tree that borrows every tag name, attribute value, and text slice directly
/// from `xml: &'a str` (`Zeroizing<String>`). Allocates ZERO unzeroized `String` / `Box<str>`
/// copies of document text or normalized XML entities (`KB-06-R4-02`).
struct XmlDoc<'a> {
    nodes: Vec<XmlNode<'a>>,
    attrs: Vec<XmlAttr<'a>>,
}

struct XmlChildren<'a> {
    doc: &'a XmlDoc<'a>,
    next: Option<usize>,
}

impl Iterator for XmlChildren<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        let cur = self.next?;
        self.next = self.doc.nodes.get(cur).and_then(|n| n.next_sibling);
        Some(cur)
    }
}

struct XmlDescendants<'a> {
    doc: &'a XmlDoc<'a>,
    root: usize,
    next: Option<usize>,
}

impl Iterator for XmlDescendants<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        let cur = self.next?;
        let node = self.doc.nodes.get(cur)?;
        if let Some(first) = node.first_child {
            self.next = Some(first);
        } else {
            let mut climb = cur;
            loop {
                if climb == self.root {
                    self.next = None;
                    break;
                }
                let n = self.doc.nodes.get(climb)?;
                if let Some(sib) = n.next_sibling {
                    self.next = Some(sib);
                    break;
                }
                let Some(parent) = n.parent else {
                    self.next = None;
                    break;
                };
                climb = parent;
            }
        }
        Some(cur)
    }
}

impl<'a> XmlDoc<'a> {
    fn push_node(
        &mut self,
        parent: Option<usize>,
        kind: XmlNodeKind<'a>,
        part: &str,
        budget: &mut OfficeBudget,
    ) -> Result<usize, OfficeError> {
        if self.nodes.len() >= MAX_OFFICE_XML_NODES as usize {
            return Err(OfficeError::ResourceLimitExceeded {
                part: part.to_owned(),
                reason: format!("XML node count exceeds {MAX_OFFICE_XML_NODES}"),
            });
        }
        budget.charge_xml_nodes(1, part)?;
        let id = self.nodes.len();
        self.nodes.push(XmlNode {
            kind,
            parent,
            first_child: None,
            last_child: None,
            next_sibling: None,
        });
        if let Some(pid) = parent {
            let prev_last = self.nodes.get(pid).and_then(|p| p.last_child);
            if let Some(last_id) = prev_last {
                if let Some(last_node) = self.nodes.get_mut(last_id) {
                    last_node.next_sibling = Some(id);
                }
            } else if let Some(parent_node) = self.nodes.get_mut(pid) {
                parent_node.first_child = Some(id);
            }
            if let Some(parent_node) = self.nodes.get_mut(pid) {
                parent_node.last_child = Some(id);
            }
        }
        Ok(id)
    }

    fn element_name(&self, id: usize) -> Option<&'a str> {
        match self.nodes.get(id)?.kind {
            XmlNodeKind::Element { local_name, .. } => Some(local_name),
            XmlNodeKind::Text { .. } => None,
        }
    }

    fn find_first_element(&self, local: &str) -> Option<usize> {
        self.nodes
            .iter()
            .enumerate()
            .find_map(|(idx, n)| match n.kind {
                XmlNodeKind::Element { local_name, .. } if local_name == local => Some(idx),
                _ => None,
            })
    }

    fn all_elements_named(&self, local: &'static str) -> impl Iterator<Item = usize> + '_ {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(move |(idx, n)| match n.kind {
                XmlNodeKind::Element { local_name, .. } if local_name == local => Some(idx),
                _ => None,
            })
    }

    fn has_ancestor_named(&self, mut id: usize, local: &str) -> bool {
        while let Some(parent_id) = self.nodes.get(id).and_then(|n| n.parent) {
            if self.element_name(parent_id) == Some(local) {
                return true;
            }
            id = parent_id;
        }
        false
    }

    fn has_ancestor_named_within(&self, mut id: usize, stop_at: usize, local: &str) -> bool {
        while id != stop_at {
            let Some(parent_id) = self.nodes.get(id).and_then(|n| n.parent) else {
                break;
            };
            if parent_id == stop_at {
                break;
            }
            if self.element_name(parent_id) == Some(local) {
                return true;
            }
            id = parent_id;
        }
        false
    }

    /// Yields only non-nested elements with `local_name == local` so nested `<si>`/`<sp>`/`<p>`
    /// tags cannot multiply `descendants()` text extraction (`EXT-01`).
    fn top_level_elements_named(&self, local: &'static str) -> impl Iterator<Item = usize> + '_ {
        self.all_elements_named(local)
            .filter(move |&idx| !self.has_ancestor_named(idx, local))
    }

    fn children(&self, id: usize) -> XmlChildren<'_> {
        XmlChildren {
            doc: self,
            next: self.nodes.get(id).and_then(|n| n.first_child),
        }
    }

    const fn descendants(&self, root: usize) -> XmlDescendants<'_> {
        XmlDescendants {
            doc: self,
            root,
            next: Some(root),
        }
    }

    fn attr_raw(&self, id: usize, local: &str) -> Option<&'a str> {
        let XmlNodeKind::Element {
            attrs_start,
            attrs_len,
            ..
        } = self.nodes.get(id)?.kind
        else {
            return None;
        };
        let end = attrs_start.checked_add(attrs_len)?;
        self.attrs
            .get(attrs_start..end)?
            .iter()
            .find(|a| a.local_name == local)
            .map(|a| a.raw_value)
    }

    /// Resolves an OOXML relationship reference attribute (`r:id`, or any prefixed `*:id` before
    /// falling back to unqualified `id`), avoiding collisions with unqualified numeric `id="..."`
    /// attributes such as `<p:sldId id="256" r:id="rId1"/>` (`KB-06-R5-01`).
    fn attr_rel_id(&self, id: usize) -> Option<&'a str> {
        let XmlNodeKind::Element {
            attrs_start,
            attrs_len,
            ..
        } = self.nodes.get(id)?.kind
        else {
            return None;
        };
        let end = attrs_start.checked_add(attrs_len)?;
        let slice = self.attrs.get(attrs_start..end)?;
        if let Some(attr) = slice
            .iter()
            .find(|a| a.local_name == "id" && a.prefix == Some("r"))
        {
            return Some(attr.raw_value);
        }
        if let Some(attr) = slice
            .iter()
            .find(|a| a.local_name == "id" && a.prefix.is_some())
        {
            return Some(attr.raw_value);
        }
        slice
            .iter()
            .find(|a| a.local_name == "id")
            .map(|a| a.raw_value)
    }

    fn elem_text_decoded_len(&self, id: usize) -> usize {
        let mut total = 0usize;
        for child_id in self.children(id) {
            if let Some(XmlNode {
                kind: XmlNodeKind::Text { raw, is_cdata },
                ..
            }) = self.nodes.get(child_id)
            {
                total = total.saturating_add(decoded_xml_len(raw, *is_cdata));
            }
        }
        total
    }

    fn push_elem_text_decoded(&self, id: usize, dst: &mut Zeroizing<String>) {
        for child_id in self.children(id) {
            if let Some(XmlNode {
                kind: XmlNodeKind::Text { raw, is_cdata },
                ..
            }) = self.nodes.get(child_id)
            {
                push_decoded_xml(dst, raw, *is_cdata);
            }
        }
    }

    fn elem_first_raw_text(&self, id: usize) -> Option<&'a str> {
        for child_id in self.children(id) {
            if let Some(XmlNode {
                kind: XmlNodeKind::Text { raw, .. },
                ..
            }) = self.nodes.get(child_id)
            {
                return Some(raw);
            }
        }
        None
    }
}

const fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_xml_name_delim(b: u8) -> bool {
    is_xml_ws(b) || matches!(b, b'<' | b'>' | b'/' | b'=' | b'"' | b'\'' | b'?' | b'!')
}

fn local_part(qname: &str) -> &str {
    qname.rsplit_once(':').map_or(qname, |(_, local)| local)
}

fn split_qname(qname: &str) -> (Option<&str>, &str) {
    match qname.rsplit_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, qname),
    }
}

fn decode_xml_entity(token: &str) -> Option<char> {
    match token {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let num_part = token.strip_prefix('#')?;
            let code = if let Some(hex) = num_part
                .strip_prefix('x')
                .or_else(|| num_part.strip_prefix('X'))
            {
                if hex.is_empty() || hex.len() > 8 {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else {
                if num_part.is_empty() || num_part.len() > 10 {
                    return None;
                }
                num_part.parse::<u32>().ok()?
            };
            if code == 0 {
                return None;
            }
            char::from_u32(code)
        }
    }
}

fn validate_xml_entities(raw: &str, part: &str) -> Result<(), OfficeError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i).copied() == Some(b'&') {
            let rest = raw.get(i + 1..).unwrap_or("");
            let semi = rest.find(';').ok_or_else(|| OfficeError::XmlParse {
                part: part.to_owned(),
                reason: String::from("unterminated XML entity reference"),
            })?;
            let token = rest.get(..semi).unwrap_or("");
            if decode_xml_entity(token).is_none() {
                return Err(OfficeError::XmlParse {
                    part: part.to_owned(),
                    reason: String::from("unsupported or invalid XML entity reference"),
                });
            }
            i = i.saturating_add(1).saturating_add(semi).saturating_add(1);
        } else {
            i = i.saturating_add(1);
        }
    }
    Ok(())
}

fn decoded_xml_len(raw: &str, is_cdata: bool) -> usize {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut len = 0usize;
    while i < bytes.len() {
        match bytes.get(i).copied() {
            Some(b'\r') => {
                len = len.saturating_add(1);
                if bytes.get(i + 1).copied() == Some(b'\n') {
                    i = i.saturating_add(2);
                } else {
                    i = i.saturating_add(1);
                }
            }
            Some(b'&') if !is_cdata => {
                if let Some(rest) = raw.get(i + 1..) {
                    if let Some(semi) = rest.find(';') {
                        if let Some(ch) = rest.get(..semi).and_then(decode_xml_entity) {
                            len = len.saturating_add(ch.len_utf8());
                            i = i.saturating_add(1).saturating_add(semi).saturating_add(1);
                            continue;
                        }
                    }
                }
                len = len.saturating_add(1);
                i = i.saturating_add(1);
            }
            _ => {
                len = len.saturating_add(1);
                i = i.saturating_add(1);
            }
        }
    }
    len
}

fn push_decoded_xml(dst: &mut Zeroizing<String>, raw: &str, is_cdata: bool) {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    while i < bytes.len() {
        match bytes.get(i).copied() {
            Some(b'\r') => {
                if let Some(seg) = raw.get(chunk_start..i) {
                    dst.push_str(seg);
                }
                dst.push('\n');
                if bytes.get(i + 1).copied() == Some(b'\n') {
                    i = i.saturating_add(2);
                } else {
                    i = i.saturating_add(1);
                }
                chunk_start = i;
            }
            Some(b'&') if !is_cdata => {
                if let Some(rest) = raw.get(i + 1..) {
                    if let Some(semi) = rest.find(';') {
                        if let Some(ch) = rest.get(..semi).and_then(decode_xml_entity) {
                            if let Some(seg) = raw.get(chunk_start..i) {
                                dst.push_str(seg);
                            }
                            dst.push(ch);
                            i = i.saturating_add(1).saturating_add(semi).saturating_add(1);
                            chunk_start = i;
                            continue;
                        }
                    }
                }
                i = i.saturating_add(1);
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }
    if let Some(tail) = raw.get(chunk_start..) {
        dst.push_str(tail);
    }
}

fn decode_xml_to_zeroizing(raw: &str) -> Zeroizing<String> {
    let exact_len = decoded_xml_len(raw, false);
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    push_decoded_xml(&mut out, raw, false);
    out
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if is_xml_ws(b) {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
}

fn read_xml_name<'a>(xml: &'a str, pos: &mut usize, part: &str) -> Result<&'a str, OfficeError> {
    let bytes = xml.as_bytes();
    let start = *pos;
    while let Some(&b) = bytes.get(*pos) {
        if is_xml_name_delim(b) {
            break;
        }
        *pos = pos.saturating_add(1);
    }
    if *pos == start {
        return Err(OfficeError::XmlParse {
            part: part.to_owned(),
            reason: String::from("expected XML name"),
        });
    }
    xml.get(start..*pos).ok_or_else(|| OfficeError::XmlParse {
        part: part.to_owned(),
        reason: String::from("invalid UTF-8 boundary in XML name"),
    })
}

struct XmlParseCtx<'a, 'b> {
    xml: &'a str,
    pos: usize,
    doc: XmlDoc<'a>,
    stack: Vec<(usize, &'a str)>,
    saw_root: bool,
    part: &'b str,
    budget: &'b mut OfficeBudget,
}

fn parse_xml_hardened<'a>(
    xml_raw: &'a str,
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<XmlDoc<'a>, OfficeError> {
    let xml = xml_raw.strip_prefix('\u{FEFF}').unwrap_or(xml_raw);
    let bytes = xml.as_bytes();
    let mut ctx = XmlParseCtx {
        xml,
        pos: 0,
        doc: XmlDoc {
            nodes: Vec::new(),
            attrs: Vec::new(),
        },
        stack: Vec::new(),
        saw_root: false,
        part,
        budget,
    };

    while ctx.pos < bytes.len() {
        if bytes.get(ctx.pos).copied() == Some(b'<') {
            parse_xml_markup_step(&mut ctx)?;
        } else {
            parse_xml_text_node(&mut ctx)?;
        }
    }

    if !ctx.stack.is_empty() || !ctx.saw_root {
        return Err(OfficeError::XmlParse {
            part: part.to_owned(),
            reason: String::from("unclosed or missing root XML element"),
        });
    }
    Ok(ctx.doc)
}

fn parse_xml_text_node(ctx: &mut XmlParseCtx<'_, '_>) -> Result<(), OfficeError> {
    let bytes = ctx.xml.as_bytes();
    let start = ctx.pos;
    while ctx.pos < bytes.len() && bytes.get(ctx.pos).copied() != Some(b'<') {
        ctx.pos = ctx.pos.saturating_add(1);
    }
    let raw = ctx
        .xml
        .get(start..ctx.pos)
        .ok_or_else(|| OfficeError::XmlParse {
            part: ctx.part.to_owned(),
            reason: String::from("invalid UTF-8 boundary in XML text"),
        })?;
    if let Some(&(parent_id, _)) = ctx.stack.last() {
        validate_xml_entities(raw, ctx.part)?;
        ctx.doc.push_node(
            Some(parent_id),
            XmlNodeKind::Text {
                raw,
                is_cdata: false,
            },
            ctx.part,
            ctx.budget,
        )?;
    } else if raw.bytes().any(|b| !is_xml_ws(b)) {
        return Err(OfficeError::XmlParse {
            part: ctx.part.to_owned(),
            reason: String::from("unexpected character data outside root element"),
        });
    }
    Ok(())
}

fn parse_xml_markup_step(ctx: &mut XmlParseCtx<'_, '_>) -> Result<(), OfficeError> {
    let bytes = ctx.xml.as_bytes();
    let rest = ctx.xml.get(ctx.pos..).unwrap_or("");
    if rest.starts_with("<!--") {
        let after = rest.get(4..).unwrap_or("");
        let end_rel = after.find("-->").ok_or_else(|| OfficeError::XmlParse {
            part: ctx.part.to_owned(),
            reason: String::from("unterminated XML comment"),
        })?;
        ctx.pos = ctx.pos.saturating_add(4 + end_rel + 3);
        return Ok(());
    }
    if rest.starts_with("<![CDATA[") {
        let Some(&(parent_id, _)) = ctx.stack.last() else {
            return Err(OfficeError::XmlParse {
                part: ctx.part.to_owned(),
                reason: String::from("CDATA section outside root element"),
            });
        };
        let after = rest.get(9..).unwrap_or("");
        let end_rel = after.find("]]>").ok_or_else(|| OfficeError::XmlParse {
            part: ctx.part.to_owned(),
            reason: String::from("unterminated CDATA section"),
        })?;
        let raw = after.get(..end_rel).unwrap_or("");
        ctx.doc.push_node(
            Some(parent_id),
            XmlNodeKind::Text {
                raw,
                is_cdata: true,
            },
            ctx.part,
            ctx.budget,
        )?;
        ctx.pos = ctx.pos.saturating_add(9 + end_rel + 3);
        return Ok(());
    }
    if rest.starts_with("<?") {
        let after = rest.get(2..).unwrap_or("");
        let end_rel = after.find("?>").ok_or_else(|| OfficeError::XmlParse {
            part: ctx.part.to_owned(),
            reason: String::from("unterminated XML processing instruction"),
        })?;
        ctx.pos = ctx.pos.saturating_add(2 + end_rel + 2);
        return Ok(());
    }
    if rest.starts_with("<!") {
        return Err(OfficeError::UnsafeXmlDeclaration {
            part: ctx.part.to_owned(),
        });
    }
    if rest.starts_with("</") {
        ctx.pos = ctx.pos.saturating_add(2);
        let close_qname = read_xml_name(ctx.xml, &mut ctx.pos, ctx.part)?;
        skip_ws(bytes, &mut ctx.pos);
        if bytes.get(ctx.pos).copied() != Some(b'>') {
            return Err(OfficeError::XmlParse {
                part: ctx.part.to_owned(),
                reason: String::from("expected '>' in closing tag"),
            });
        }
        ctx.pos = ctx.pos.saturating_add(1);
        let Some((_, open_qname)) = ctx.stack.pop() else {
            return Err(OfficeError::XmlParse {
                part: ctx.part.to_owned(),
                reason: String::from("unexpected closing XML tag"),
            });
        };
        if open_qname != close_qname {
            return Err(OfficeError::XmlParse {
                part: ctx.part.to_owned(),
                reason: String::from("mismatched XML closing tag"),
            });
        }
        return Ok(());
    }

    parse_xml_start_tag(ctx)
}

fn parse_xml_start_tag(ctx: &mut XmlParseCtx<'_, '_>) -> Result<(), OfficeError> {
    // Start tag: `<qname attr="val" ...>` or `<qname .../>`
    ctx.pos = ctx.pos.saturating_add(1);
    let qname = read_xml_name(ctx.xml, &mut ctx.pos, ctx.part)?;
    let attrs_start = ctx.doc.attrs.len();
    let self_closing = parse_xml_tag_attrs(ctx.xml, &mut ctx.pos, &mut ctx.doc.attrs, ctx.part)?;
    let attrs_len = ctx.doc.attrs.len().saturating_sub(attrs_start);

    let parent_id = ctx.stack.last().map(|&(id, _)| id);
    if parent_id.is_none() {
        if ctx.saw_root {
            return Err(OfficeError::XmlParse {
                part: ctx.part.to_owned(),
                reason: String::from("multiple root XML elements"),
            });
        }
        ctx.saw_root = true;
    }
    let node_id = ctx.doc.push_node(
        parent_id,
        XmlNodeKind::Element {
            local_name: local_part(qname),
            attrs_start,
            attrs_len,
        },
        ctx.part,
        ctx.budget,
    )?;
    if !self_closing {
        if ctx.stack.len() >= MAX_OFFICE_XML_DEPTH {
            return Err(OfficeError::ResourceLimitExceeded {
                part: ctx.part.to_owned(),
                reason: format!("XML nesting depth exceeds {MAX_OFFICE_XML_DEPTH}"),
            });
        }
        ctx.stack.push((node_id, qname));
    }
    Ok(())
}

fn parse_xml_tag_attrs<'a>(
    xml: &'a str,
    pos: &mut usize,
    attrs: &mut Vec<XmlAttr<'a>>,
    part: &str,
) -> Result<bool, OfficeError> {
    let bytes = xml.as_bytes();
    loop {
        skip_ws(bytes, pos);
        match bytes.get(*pos).copied() {
            Some(b'>') => {
                *pos = pos.saturating_add(1);
                return Ok(false);
            }
            Some(b'/') => {
                if bytes.get(pos.saturating_add(1)).copied() != Some(b'>') {
                    return Err(OfficeError::XmlParse {
                        part: part.to_owned(),
                        reason: String::from("expected '/>' in self-closing tag"),
                    });
                }
                *pos = pos.saturating_add(2);
                return Ok(true);
            }
            None => {
                return Err(OfficeError::XmlParse {
                    part: part.to_owned(),
                    reason: String::from("unexpected EOF inside XML start tag"),
                });
            }
            Some(_) => {}
        }

        let attr_qname = read_xml_name(xml, pos, part)?;
        skip_ws(bytes, pos);
        if bytes.get(*pos).copied() != Some(b'=') {
            return Err(OfficeError::XmlParse {
                part: part.to_owned(),
                reason: String::from("expected '=' after XML attribute name"),
            });
        }
        *pos = pos.saturating_add(1);
        skip_ws(bytes, pos);
        let Some(quote @ (b'"' | b'\'')) = bytes.get(*pos).copied() else {
            return Err(OfficeError::XmlParse {
                part: part.to_owned(),
                reason: String::from("expected quoted XML attribute value"),
            });
        };
        *pos = pos.saturating_add(1);
        let val_start = *pos;
        while let Some(&b) = bytes.get(*pos) {
            if b == quote {
                break;
            }
            if b == b'<' {
                return Err(OfficeError::XmlParse {
                    part: part.to_owned(),
                    reason: String::from("unescaped '<' inside XML attribute value"),
                });
            }
            *pos = pos.saturating_add(1);
        }
        if bytes.get(*pos).copied() != Some(quote) {
            return Err(OfficeError::XmlParse {
                part: part.to_owned(),
                reason: String::from("unterminated XML attribute value"),
            });
        }
        let raw_value = xml
            .get(val_start..*pos)
            .ok_or_else(|| OfficeError::XmlParse {
                part: part.to_owned(),
                reason: String::from("invalid UTF-8 boundary in XML attribute value"),
            })?;
        *pos = pos.saturating_add(1);
        validate_xml_entities(raw_value, part)?;

        let is_ns_decl = attr_qname == "xmlns" || attr_qname.starts_with("xmlns:");
        if !is_ns_decl {
            if attrs.len() >= MAX_OFFICE_XML_ATTRS {
                return Err(OfficeError::ResourceLimitExceeded {
                    part: part.to_owned(),
                    reason: format!("XML attribute count exceeds {MAX_OFFICE_XML_ATTRS}"),
                });
            }
            let (prefix, local_name) = split_qname(attr_qname);
            attrs.push(XmlAttr {
                prefix,
                local_name,
                raw_value,
            });
        }
    }
}

fn parse_docx_paragraph(
    doc: &XmlDoc<'_>,
    p_id: usize,
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Option<DocxBlock>, OfficeError> {
    let mut exact_len = 0usize;
    for desc_id in doc.descendants(p_id) {
        match doc.element_name(desc_id) {
            Some("t") => {
                exact_len = exact_len.saturating_add(doc.elem_text_decoded_len(desc_id));
            }
            Some("tab" | "br" | "cr") => {
                exact_len = exact_len.saturating_add(1);
            }
            _ => {}
        }
    }
    if exact_len == 0 {
        return Ok(None);
    }
    budget.charge_text(exact_len, part)?;
    let mut text = Zeroizing::new(String::with_capacity(exact_len));
    for desc_id in doc.descendants(p_id) {
        match doc.element_name(desc_id) {
            Some("t") => doc.push_elem_text_decoded(desc_id, &mut text),
            Some("tab") => text.push('\t'),
            Some("br" | "cr") => text.push('\n'),
            _ => {}
        }
    }
    if text.trim().is_empty() {
        return Ok(None);
    }

    let mut heading_level: Option<u8> = None;
    let mut list_level: Option<u8> = None;

    if let Some(ppr_id) = doc
        .children(p_id)
        .find(|&cid| doc.element_name(cid) == Some("pPr"))
    {
        for child_id in doc.children(ppr_id) {
            match doc.element_name(child_id) {
                Some("pStyle") => {
                    if let Some(val) = doc.attr_raw(child_id, "val") {
                        heading_level = parse_heading_level(val);
                    }
                }
                Some("numPr") => {
                    let ilvl = doc
                        .children(child_id)
                        .find(|&cid| doc.element_name(cid) == Some("ilvl"))
                        .and_then(|nid| doc.attr_raw(nid, "val"))
                        .and_then(|v| v.parse::<u8>().ok())
                        .unwrap_or(0);
                    list_level = Some(ilvl);
                }
                _ => {}
            }
        }
    }

    if let Some(level) = heading_level {
        Ok(Some(DocxBlock::Heading { level, text }))
    } else if let Some(level) = list_level {
        Ok(Some(DocxBlock::ListItem { level, text }))
    } else {
        Ok(Some(DocxBlock::Paragraph(text)))
    }
}

fn parse_heading_level(style: &str) -> Option<u8> {
    if style.len() >= 7
        && style
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("heading"))
    {
        let rest = style.get(7..).unwrap_or("");
        let digits = rest.trim_start_matches([' ', '-', '_']);
        if let Ok(lvl) = digits.parse::<u8>() {
            return Some(lvl.clamp(1, 6));
        }
    }
    if style.eq_ignore_ascii_case("title") {
        return Some(1);
    }
    if style.eq_ignore_ascii_case("subtitle") {
        return Some(2);
    }
    None
}

fn parse_docx_table(
    doc: &XmlDoc<'_>,
    tbl_id: usize,
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Vec<Vec<Zeroizing<String>>>, OfficeError> {
    let mut rows = Vec::new();
    for tr_id in doc
        .children(tbl_id)
        .filter(|&id| doc.element_name(id) == Some("tr"))
    {
        let mut cells = Vec::new();
        for tc_id in doc
            .children(tr_id)
            .filter(|&id| doc.element_name(id) == Some("tc"))
        {
            let mut exact_len = 0usize;
            let mut first_p = true;
            for p_id in doc
                .children(tc_id)
                .filter(|&id| doc.element_name(id) == Some("p"))
            {
                let mut para_len = 0usize;
                for t_id in doc
                    .descendants(p_id)
                    .filter(|&id| doc.element_name(id) == Some("t"))
                {
                    para_len = para_len.saturating_add(doc.elem_text_decoded_len(t_id));
                }
                if !first_p && para_len > 0 {
                    exact_len = exact_len.saturating_add(1);
                }
                exact_len = exact_len.saturating_add(para_len);
                first_p = false;
            }

            budget.charge_text(exact_len, part)?;
            let mut cell_text = Zeroizing::new(String::with_capacity(exact_len));
            let mut first_p = true;
            for p_id in doc
                .children(tc_id)
                .filter(|&id| doc.element_name(id) == Some("p"))
            {
                let mut para_has_text = false;
                for t_id in doc
                    .descendants(p_id)
                    .filter(|&id| doc.element_name(id) == Some("t"))
                {
                    if doc.elem_text_decoded_len(t_id) > 0 {
                        if !first_p && !para_has_text {
                            cell_text.push(' ');
                        }
                        doc.push_elem_text_decoded(t_id, &mut cell_text);
                        para_has_text = true;
                    }
                }
                first_p = false;
            }
            cells.push(cell_text);
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    Ok(rows)
}

fn calc_table_formatted_len(rows: &[Vec<Zeroizing<String>>]) -> usize {
    let mut len = 0usize;
    for row in rows {
        len = len.saturating_add("| ".len());
        for (idx, cell) in row.iter().enumerate() {
            if idx > 0 {
                len = len.saturating_add(" | ".len());
            }
            len = len.saturating_add(cell.trim().len());
        }
        len = len.saturating_add(" |\n".len());
    }
    len
}

fn format_table_into(rows: &[Vec<Zeroizing<String>>], out: &mut Zeroizing<String>) {
    for row in rows {
        out.push_str("| ");
        for (idx, cell) in row.iter().enumerate() {
            if idx > 0 {
                out.push_str(" | ");
            }
            out.push_str(cell.trim());
        }
        out.push_str(" |\n");
    }
}

fn parse_xlsx_shared_strings(
    archive: &SecureZipArchive<'_>,
    budget: &mut OfficeBudget,
) -> Result<Vec<Zeroizing<String>>, OfficeError> {
    if archive.find_entry_index("xl/sharedStrings.xml").is_none() {
        return Ok(Vec::new());
    }
    let xml = read_xml_part_string(archive, "xl/sharedStrings.xml", budget)?;
    let doc = parse_xml_hardened(&xml, "xl/sharedStrings.xml", budget)?;
    let mut out = Vec::new();
    for si_id in doc.top_level_elements_named("si") {
        let mut exact_len = 0usize;
        for t_id in doc
            .descendants(si_id)
            .filter(|&id| doc.element_name(id) == Some("t"))
        {
            exact_len = exact_len.saturating_add(doc.elem_text_decoded_len(t_id));
        }
        budget.charge_text(exact_len, "xl/sharedStrings.xml")?;
        let mut s = Zeroizing::new(String::with_capacity(exact_len));
        for t_id in doc
            .descendants(si_id)
            .filter(|&id| doc.element_name(id) == Some("t"))
        {
            doc.push_elem_text_decoded(t_id, &mut s);
        }
        out.push(s);
    }
    Ok(out)
}

fn parse_xlsx_sheet(
    archive: &SecureZipArchive<'_>,
    name: Zeroizing<String>,
    path: &str,
    shared: &[Zeroizing<String>],
    budget: &mut OfficeBudget,
) -> Result<XlsxSheet, OfficeError> {
    let xml = read_xml_part_string(archive, path, budget)?;
    let doc = parse_xml_hardened(&xml, path, budget)?;

    let mut rows: Vec<Vec<Zeroizing<String>>> = Vec::new();
    let mut max_cols = 0usize;

    if let Some(sheet_data_id) = doc.find_first_element("sheetData") {
        for row_id in doc
            .children(sheet_data_id)
            .filter(|&id| doc.element_name(id) == Some("row"))
        {
            if rows.len() >= MAX_XLSX_ROWS {
                break;
            }
            let row = parse_xlsx_row(&doc, row_id, shared, path, budget)?;
            max_cols = max_cols.max(row.len());
            rows.push(row);
        }
    }

    Ok(XlsxSheet {
        name,
        rows,
        max_cols,
    })
}

fn parse_xlsx_row(
    doc: &XmlDoc<'_>,
    row_id: usize,
    shared: &[Zeroizing<String>],
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Vec<Zeroizing<String>>, OfficeError> {
    let mut row: Vec<Zeroizing<String>> = Vec::new();
    let mut fallback_col = 0usize;

    for cell_id in doc
        .children(row_id)
        .filter(|&id| doc.element_name(id) == Some("c"))
    {
        let col_idx = doc
            .attr_raw(cell_id, "r")
            .and_then(parse_excel_col_index)
            .unwrap_or(fallback_col);
        fallback_col = col_idx.saturating_add(1);
        if col_idx >= MAX_XLSX_COLS {
            continue;
        }
        let target_len = col_idx.saturating_add(1);
        if target_len > row.len() {
            let added = target_len.saturating_sub(row.len());
            budget.charge_xlsx_cells(added, part)?;
            while row.len() < target_len {
                row.push(Zeroizing::new(String::new()));
            }
        }
        let val = extract_xlsx_cell_value(doc, cell_id, shared, part, budget)?;
        if let Some(slot) = row.get_mut(col_idx) {
            *slot = val;
        }
    }
    Ok(row)
}

fn extract_xlsx_cell_value(
    doc: &XmlDoc<'_>,
    cell_id: usize,
    shared: &[Zeroizing<String>],
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Zeroizing<String>, OfficeError> {
    let cell_type = doc.attr_raw(cell_id, "t").unwrap_or("");
    if cell_type == "inlineStr" {
        let mut exact_len = 0usize;
        for t_id in doc
            .descendants(cell_id)
            .filter(|&id| doc.element_name(id) == Some("t"))
        {
            exact_len = exact_len.saturating_add(doc.elem_text_decoded_len(t_id));
        }
        budget.charge_text(exact_len, part)?;
        let mut s = Zeroizing::new(String::with_capacity(exact_len));
        for t_id in doc
            .descendants(cell_id)
            .filter(|&id| doc.element_name(id) == Some("t"))
        {
            doc.push_elem_text_decoded(t_id, &mut s);
        }
        return Ok(s);
    }

    let v_id_opt = doc
        .children(cell_id)
        .find(|&id| doc.element_name(id) == Some("v"));

    match cell_type {
        "s" => {
            if let Some(s) = v_id_opt
                .and_then(|vid| doc.elem_first_raw_text(vid))
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .and_then(|idx| shared.get(idx))
            {
                budget.charge_text(s.len(), part)?;
                Ok(Zeroizing::new(s.as_str().to_owned()))
            } else {
                Ok(Zeroizing::new(String::new()))
            }
        }
        "b" => {
            let raw_v = v_id_opt
                .and_then(|vid| doc.elem_first_raw_text(vid))
                .unwrap_or("");
            let label = if raw_v.trim() == "1" { "TRUE" } else { "FALSE" };
            budget.charge_text(label.len(), part)?;
            Ok(Zeroizing::new(String::from(label)))
        }
        _ => match v_id_opt {
            Some(vid) => {
                let exact_len = doc.elem_text_decoded_len(vid);
                budget.charge_text(exact_len, part)?;
                let mut out = Zeroizing::new(String::with_capacity(exact_len));
                doc.push_elem_text_decoded(vid, &mut out);
                Ok(out)
            }
            None => Ok(Zeroizing::new(String::new())),
        },
    }
}

fn parse_excel_col_index(cell_ref: &str) -> Option<usize> {
    let mut col = 0usize;
    let mut saw_letter = false;
    for b in cell_ref.bytes() {
        let up = b.to_ascii_uppercase();
        if up.is_ascii_uppercase() {
            saw_letter = true;
            let digit = usize::from(up - b'A') + 1;
            col = col.checked_mul(26)?.checked_add(digit)?;
        } else {
            break;
        }
    }
    if saw_letter && col > 0 {
        Some(col - 1)
    } else {
        None
    }
}

/// `O(1)` lookup table for OOXML `.rels` entries plus deterministic document-order targets (`EXT-01`).
struct RelMap {
    by_id: HashMap<ZeroizingKey, Zeroizing<String>>,
    targets: Vec<Zeroizing<String>>,
}

impl RelMap {
    fn empty() -> Self {
        Self {
            by_id: HashMap::new(),
            targets: Vec::new(),
        }
    }

    fn get(&self, rid: &str) -> Option<&str> {
        self.by_id.get(rid).map(|v| v.as_str())
    }
}

fn collect_pptx_slide_paths(
    archive: &SecureZipArchive<'_>,
    pres_doc: &XmlDoc<'_>,
    rels: &RelMap,
) -> Vec<Zeroizing<String>> {
    let mut paths = Vec::new();
    let mut seen_targets: HashSet<ZeroizingKey> = HashSet::new();
    for sld_id in pres_doc.all_elements_named("sldId") {
        if paths.len() >= MAX_PPTX_SLIDES {
            break;
        }
        if let Some(rid) = pres_doc.attr_rel_id(sld_id) {
            if let Some(target) = rels.get(rid) {
                let full = resolve_ooxml_path("ppt", target);
                if archive.find_entry_index(&full).is_some()
                    && seen_targets.insert(ZeroizingKey::from_ascii_lower(&full))
                {
                    paths.push(full);
                }
            }
        }
    }

    if !paths.is_empty() {
        return paths;
    }

    let mut fallback: Vec<(u32, Zeroizing<String>)> = archive
        .entries()
        .iter()
        .filter(|e| !e.is_dir)
        .filter_map(|e| {
            let rest = e.name.strip_prefix("ppt/slides/slide")?;
            let num_str = rest.strip_suffix(".xml")?;
            let num = num_str.parse::<u32>().ok()?;
            Some((num, Zeroizing::new(e.name.clone())))
        })
        .collect();
    fallback.sort_by_key(|(n, _)| *n);
    fallback
        .into_iter()
        .filter(|(_, p)| seen_targets.insert(ZeroizingKey::from_ascii_lower(p)))
        .take(MAX_PPTX_SLIDES)
        .map(|(_, p)| p)
        .collect()
}

fn parse_pptx_slide(
    archive: &SecureZipArchive<'_>,
    index: usize,
    slide_path: &str,
    budget: &mut OfficeBudget,
    seen_images: &mut HashSet<ZeroizingKey>,
    seen_notes: &mut HashSet<ZeroizingKey>,
) -> Result<PptxSlide, OfficeError> {
    let xml = read_xml_part_string(archive, slide_path, budget)?;
    let doc = parse_xml_hardened(&xml, slide_path, budget)?;

    let mut title = Zeroizing::new(String::new());
    let mut body_lines = Vec::new();

    for sp_id in doc.top_level_elements_named("sp") {
        let is_title = doc.descendants(sp_id).any(|nid| {
            doc.element_name(nid) == Some("ph")
                && matches!(doc.attr_raw(nid, "type"), Some("title" | "ctrTitle"))
        });

        for p_id in doc.descendants(sp_id).filter(|&nid| {
            doc.element_name(nid) == Some("p") && !doc.has_ancestor_named_within(nid, sp_id, "p")
        }) {
            let line = collect_drawing_paragraph_text(&doc, p_id, slide_path, budget)?;
            if line.trim().is_empty() {
                continue;
            }
            if is_title && title.is_empty() {
                title = line;
            } else {
                if body_lines.len() >= MAX_PPTX_LINES_PER_SLIDE {
                    return Err(OfficeError::ResourceLimitExceeded {
                        part: slide_path.to_owned(),
                        reason: format!("PPTX slide line count exceeds {MAX_PPTX_LINES_PER_SLIDE}"),
                    });
                }
                body_lines.push(line);
            }
        }
    }

    let slide_dir = slide_path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let rels_path = slide_rels_path(slide_path);
    let slide_rels = parse_relationships_optional(archive, &rels_path, budget)?;
    let notes = load_pptx_slide_notes(archive, slide_dir, &slide_rels, budget, seen_notes)?;
    let images = load_pptx_slide_images(archive, slide_dir, &slide_rels, budget, seen_images)?;

    Ok(PptxSlide {
        index,
        title,
        body_lines,
        notes,
        images,
    })
}

fn collect_drawing_paragraph_text(
    doc: &XmlDoc<'_>,
    p_id: usize,
    part: &str,
    budget: &mut OfficeBudget,
) -> Result<Zeroizing<String>, OfficeError> {
    let mut exact_len = 0usize;
    for desc_id in doc.descendants(p_id) {
        match doc.element_name(desc_id) {
            Some("t") => {
                exact_len = exact_len.saturating_add(doc.elem_text_decoded_len(desc_id));
            }
            Some("br") => {
                exact_len = exact_len.saturating_add(1);
            }
            _ => {}
        }
    }
    budget.charge_text(exact_len, part)?;
    let mut line = Zeroizing::new(String::with_capacity(exact_len));
    for desc_id in doc.descendants(p_id) {
        match doc.element_name(desc_id) {
            Some("t") => doc.push_elem_text_decoded(desc_id, &mut line),
            Some("br") => line.push(' '),
            _ => {}
        }
    }
    Ok(line)
}

fn slide_rels_path(slide_path: &str) -> Zeroizing<String> {
    if let Some((dir, file)) = slide_path.rsplit_once('/') {
        let cap = dir.len() + "/_rels/".len() + file.len() + ".rels".len();
        let mut out = Zeroizing::new(String::with_capacity(cap));
        out.push_str(dir);
        out.push_str("/_rels/");
        out.push_str(file);
        out.push_str(".rels");
        out
    } else {
        let cap = "_rels/".len() + slide_path.len() + ".rels".len();
        let mut out = Zeroizing::new(String::with_capacity(cap));
        out.push_str("_rels/");
        out.push_str(slide_path);
        out.push_str(".rels");
        out
    }
}

fn load_pptx_slide_notes(
    archive: &SecureZipArchive<'_>,
    slide_dir: &str,
    slide_rels: &RelMap,
    budget: &mut OfficeBudget,
    seen_notes: &mut HashSet<ZeroizingKey>,
) -> Result<Zeroizing<String>, OfficeError> {
    let notes_target = slide_rels
        .targets
        .iter()
        .map(|t| t.as_str())
        .find(|t| contains_ascii_icase(t.as_bytes(), b"notesslide"));
    let Some(target) = notes_target else {
        return Ok(Zeroizing::new(String::new()));
    };
    let full = resolve_ooxml_path(slide_dir, target);
    if !seen_notes.insert(ZeroizingKey::from_ascii_lower(&full)) {
        return Ok(Zeroizing::new(String::new()));
    }
    if archive.find_entry_index(&full).is_none() {
        return Ok(Zeroizing::new(String::new()));
    }
    let xml = read_xml_part_string(archive, &full, budget)?;
    let doc = parse_xml_hardened(&xml, &full, budget)?;

    let mut collected: Vec<Zeroizing<String>> = Vec::new();
    let mut total_len = 0usize;
    for p_id in doc.top_level_elements_named("p") {
        let line = collect_drawing_paragraph_text(&doc, p_id, &full, budget)?;
        let trimmed_len = line.trim().len();
        if trimmed_len > 0 {
            if !collected.is_empty() {
                total_len = total_len.saturating_add(1);
            }
            total_len = total_len.saturating_add(trimmed_len);
            collected.push(line);
        }
    }
    budget.charge_text(total_len, &full)?;
    let mut out = Zeroizing::new(String::with_capacity(total_len));
    for (idx, line) in collected.iter().enumerate() {
        let trimmed = line.trim();
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(trimmed);
    }
    Ok(out)
}

fn load_pptx_slide_images(
    archive: &SecureZipArchive<'_>,
    slide_dir: &str,
    slide_rels: &RelMap,
    budget: &mut OfficeBudget,
    seen_images: &mut HashSet<ZeroizingKey>,
) -> Result<Vec<EmbeddedImage>, OfficeError> {
    let mut images = Vec::new();
    for target in &slide_rels.targets {
        if budget.total_images >= MAX_OFFICE_IMAGES {
            break;
        }
        let full = resolve_ooxml_path(slide_dir, target);
        if !is_supported_image_path(&full) {
            continue;
        }
        if !seen_images.insert(ZeroizingKey::from_ascii_lower(&full)) {
            continue;
        }
        // CRT-32: Pre-check declared embedded image size against single & cumulative image
        // budgets BEFORE decompressing into locked RAM.
        if let Some(idx) = archive.find_entry_index(&full) {
            if let Some(entry) = archive.entries().get(idx) {
                let declared = usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX);
                budget.check_image(declared, &full)?;
            }
        }
        let mut locked = match archive.read_entry_by_name(&full) {
            Ok(bytes) => bytes,
            // Only tolerate dangling `.rels` references; propagate CR-003 & CRC errors (`EXT-10`).
            Err(ZipError::EntryNotFound { .. }) => continue,
            Err(err) => return Err(OfficeError::Zip(err)),
        };
        if locked.is_empty() {
            locked.zeroize_in_place();
            continue;
        }
        if let Err(err) = budget.charge_image(locked.len(), &full) {
            locked.zeroize_in_place();
            return Err(err);
        }
        let bytes = Zeroizing::new(locked.as_bytes().to_vec());
        locked.zeroize_in_place();
        let name = Zeroizing::new(full.rsplit('/').next().unwrap_or(&full).to_owned());
        images.push(EmbeddedImage { name, bytes });
    }
    Ok(images)
}

fn extract_media_images(
    archive: &SecureZipArchive<'_>,
    prefix: &str,
    budget: &mut OfficeBudget,
) -> Result<Vec<EmbeddedImage>, OfficeError> {
    let mut images = Vec::new();
    let mut seen_images: HashSet<ZeroizingKey> = HashSet::new();
    for (idx, entry) in archive.entries().iter().enumerate() {
        if budget.total_images >= MAX_OFFICE_IMAGES {
            break;
        }
        if entry.is_dir || !entry.name.starts_with(prefix) || !is_supported_image_path(&entry.name)
        {
            continue;
        }
        if !seen_images.insert(ZeroizingKey::from_ascii_lower(&entry.name)) {
            continue;
        }
        // CRT-32: Pre-check declared embedded image size before decompressing into locked RAM.
        let declared = usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX);
        budget.check_image(declared, &entry.name)?;
        let mut locked = archive.read_entry_bytes(idx)?;
        if locked.is_empty() {
            locked.zeroize_in_place();
            continue;
        }
        if let Err(err) = budget.charge_image(locked.len(), &entry.name) {
            locked.zeroize_in_place();
            return Err(err);
        }
        let bytes = Zeroizing::new(locked.as_bytes().to_vec());
        locked.zeroize_in_place();
        let name = Zeroizing::new(
            entry
                .name
                .rsplit('/')
                .next()
                .unwrap_or(&entry.name)
                .to_owned(),
        );
        images.push(EmbeddedImage { name, bytes });
    }
    Ok(images)
}

fn is_supported_image_path(path: &str) -> bool {
    let Some(ext) = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
    else {
        return false;
    };
    ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("gif")
        || ext.eq_ignore_ascii_case("bmp")
        || ext.eq_ignore_ascii_case("webp")
        || ext.eq_ignore_ascii_case("tif")
        || ext.eq_ignore_ascii_case("tiff")
        || ext.eq_ignore_ascii_case("ico")
}

fn parse_relationships_optional(
    archive: &SecureZipArchive<'_>,
    rels_path: &str,
    budget: &mut OfficeBudget,
) -> Result<RelMap, OfficeError> {
    if archive.find_entry_index(rels_path).is_none() {
        return Ok(RelMap::empty());
    }
    let xml = read_xml_part_string(archive, rels_path, budget)?;
    let doc = parse_xml_hardened(&xml, rels_path, budget)?;
    let mut by_id = HashMap::new();
    let mut targets = Vec::new();
    for rel_id in doc.all_elements_named("Relationship") {
        if let (Some(id), Some(target)) =
            (doc.attr_raw(rel_id, "Id"), doc.attr_raw(rel_id, "Target"))
        {
            // Reject external relationship URLs strictly (`CR-003` zero network).
            if doc
                .attr_raw(rel_id, "TargetMode")
                .is_some_and(|m| m.eq_ignore_ascii_case("External"))
            {
                continue;
            }
            let decoded_id = decode_xml_to_zeroizing(id);
            let decoded_target = decode_xml_to_zeroizing(target);
            targets.push(decoded_target.clone());
            by_id
                .entry(ZeroizingKey::from_zeroizing(decoded_id))
                .or_insert(decoded_target);
        }
    }
    Ok(RelMap { by_id, targets })
}

fn resolve_ooxml_path(base_dir: &str, target: &str) -> Zeroizing<String> {
    let is_rooted = target.starts_with('/') || target.starts_with('\\');
    let mut parts: Vec<&str> = if is_rooted {
        Vec::new()
    } else {
        base_dir
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect()
    };
    for seg in target.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let exact_len = parts.iter().map(|s| s.len()).sum::<usize>() + parts.len().saturating_sub(1);
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    for (idx, seg) in parts.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_zip::build_zip_in_memory;
    use crate::viewer::ContentKind;

    #[test]
    fn parse_docx_headings_lists_tables_and_embedded_image() {
        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Секретный отчёт</w:t></w:r></w:p>
    <w:p><w:r><w:t>Обычный абзац текста.</w:t></w:r></w:p>
    <w:p><w:pPr><w:numPr><w:ilvl w:val="0"/></w:numPr></w:pPr><w:r><w:t>Пункт списка 1</w:t></w:r></w:p>
    <w:tbl>
      <w:tr><w:tc><w:p><w:r><w:t>Ключ</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Значение</w:t></w:r></w:p></w:tc></w:tr>
      <w:tr><w:tc><w:p><w:r><w:t>K1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>V1</w:t></w:r></w:p></w:tc></w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
        let fake_png = b"\x89PNG\r\n\x1a\nFAKEPNG";
        let docx = build_zip_in_memory(
            &[
                ("word/document.xml", doc_xml.as_bytes()),
                ("word/media/image1.png", fake_png),
            ],
            true,
        )
        .expect("build docx");

        let zip = SecureZipArchive::parse(&docx, ZipLimits::default()).expect("zip");
        assert_eq!(zip.detect_ooxml_kind(), Some(ContentKind::OfficeDocx));

        let parsed = parse_docx(&docx).expect("parse docx");
        assert_eq!(parsed.blocks.len(), 4);
        assert_eq!(parsed.images.len(), 1);
        assert_eq!(parsed.images[0].name.as_str(), "image1.png");
        let text = parsed.to_formatted_text();
        assert!(text.contains("# Секретный отчёт"));
        assert!(text.contains("Обычный абзац текста."));
        assert!(text.contains("• Пункт списка 1"));
        assert!(text.contains("| Ключ | Значение |"));
        assert!(text.contains("image1.png"));
    }

    #[test]
    fn parse_xlsx_multi_sheet_shared_and_sparse_cells() {
        let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Бюджет" sheetId="1" r:id="rId1"/>
    <sheet name="Архив" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
        let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
        let shared_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>Статья</t></si>
  <si><t>Сервер</t></si>
</sst>"#;
        let sheet1_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Сумма</t></is></c></row>
    <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="b"><v>1</v></c><c r="C2"><v>4200</v></c></row>
  </sheetData>
</worksheet>"#;
        let sheet2_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>2026</v></c></row></sheetData>
</worksheet>"#;

        let xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
                ("xl/sharedStrings.xml", shared_xml.as_bytes()),
                ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
                ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
            ],
            true,
        )
        .expect("build xlsx");

        let wb = parse_xlsx(&xlsx).expect("parse xlsx");
        assert_eq!(wb.sheets.len(), 2);
        assert_eq!(wb.sheets[0].name.as_str(), "Бюджет");
        assert_eq!(wb.sheets[0].max_cols, 3);
        assert_eq!(wb.sheets[0].rows[0][0].as_str(), "Статья");
        assert_eq!(wb.sheets[0].rows[0][1].as_str(), "");
        assert_eq!(wb.sheets[0].rows[0][2].as_str(), "Сумма");
        assert_eq!(wb.sheets[0].rows[1][1].as_str(), "TRUE");
        assert_eq!(wb.sheets[0].rows[1][2].as_str(), "4200");
        assert_eq!(wb.sheets[1].name.as_str(), "Архив");
        assert_eq!(wb.sheets[1].rows[0][0].as_str(), "2026");
    }

    #[test]
    fn kb15a_03_parse_xlsx_missing_sheet_name_has_zero_hardcoded_cyrillic() {
        let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;
        let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
        let sheet1_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>OK</t></is></c></row></sheetData>
</worksheet>"#;
        let xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
                ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
            ],
            true,
        )
        .expect("build xlsx");

        let wb = parse_xlsx(&xlsx).expect("parse xlsx");
        assert_eq!(wb.sheets.len(), 1);
        assert!(
            wb.sheets[0].name.is_empty(),
            "missing XLSX sheet name must not default to hardcoded Cyrillic: {:?}",
            wb.sheets[0].name.as_str()
        );
        for lang in crate::ALL_LANGS {
            let fallback = crate::office_default_sheet_name(lang);
            assert!(!fallback.trim().is_empty());
            if lang != crate::Lang::Ru {
                assert!(
                    !fallback
                        .chars()
                        .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
                    "Cyrillic leak in office_default_sheet_name({lang:?}): {fallback:?}"
                );
            }
        }
    }

    #[test]
    fn parse_pptx_slides_notes_and_embedded_images() {
        let pres_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
        let pres_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="slides/slide1.xml"/>
</Relationships>"#;
        let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>План защиты</a:t></a:r></a:p></p:txBody></p:sp>
    <p:sp><p:nvSpPr><p:nvPr/></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>Нулевой след на диске</a:t></a:r></a:p></p:txBody></p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
        let slide1_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="../notesSlides/notesSlide1.xml"/>
  <Relationship Id="rId2" Target="../media/chart1.png"/>
</Relationships>"#;
        let notes1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
         xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Напомнить про VirtualLock</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#;

        let pptx = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_xml.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
                ("ppt/slides/slide1.xml", slide1.as_bytes()),
                ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.as_bytes()),
                ("ppt/notesSlides/notesSlide1.xml", notes1.as_bytes()),
                ("ppt/media/chart1.png", b"\x89PNG\r\n\x1a\nCHART"),
            ],
            true,
        )
        .expect("build pptx");

        let pres = parse_pptx(&pptx).expect("parse pptx");
        assert_eq!(pres.slides.len(), 1);
        assert_eq!(pres.slides[0].title.as_str(), "План защиты");
        assert_eq!(
            pres.slides[0].body_lines[0].as_str(),
            "Нулевой след на диске"
        );
        assert_eq!(pres.slides[0].notes.as_str(), "Напомнить про VirtualLock");
        assert_eq!(pres.slides[0].images.len(), 1);
        assert_eq!(pres.slides[0].images[0].name.as_str(), "chart1.png");
    }

    #[test]
    fn cr003_rejects_xxe_and_billion_laughs_dtd() {
        let evil_xml = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY lol "lolololol">]>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>&lol;</w:t></w:r></w:p></w:body>
</w:document>"#;
        let evil_docx = build_zip_in_memory(&[("word/document.xml", evil_xml.as_bytes())], false)
            .expect("build evil docx");
        assert!(matches!(
            parse_docx(&evil_docx),
            Err(OfficeError::UnsafeXmlDeclaration { .. })
        ));
    }

    #[test]
    fn kb06_11_multi_run_docx_and_xlsx_inline_str_exact_capacity_parse() {
        let mut runs = String::new();
        for i in 0..40 {
            runs.push_str(&format!("<w:r><w:t>Сегмент-{i:02}-Секрет </w:t></w:r>"));
        }
        let doc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p>{runs}</w:p></w:body>
</w:document>"#
        );
        let docx = build_zip_in_memory(&[("word/document.xml", doc_xml.as_bytes())], true)
            .expect("build multi-run docx");
        let parsed = parse_docx(&docx).expect("parse multi-run docx");
        let txt = parsed.to_formatted_text();
        assert!(txt.contains("Сегмент-00-Секрет"));
        assert!(txt.contains("Сегмент-39-Секрет"));
    }

    #[test]
    fn kb06_r4_02_zero_alloc_ooxml_entities_cdata_bom_guards_and_embedded_image_wipe() {
        let doc_xml = "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
<!-- header comment -->\r\n\
<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\r\n\
  <w:body>\r\n\
    <w:p><w:r><w:t>ROXML_ENTITY_LONG_CANARY_4411 &amp; &quot;ROXML_ENTITY_SECOND_PART_4422&quot; &lt;tag&gt; &apos;ok&apos; &#1040;&#x042F;\r\nLine2</w:t></w:r></w:p>\r\n\
    <w:p><w:r><w:t><![CDATA[Raw &amp; <literal> CDATA]]></w:t></w:r></w:p>\r\n\
  </w:body>\r\n\
</w:document>";
        let docx = build_zip_in_memory(
            &[
                ("word/document.xml", doc_xml.as_bytes()),
                ("word/media/secret_img.png", b"\x89PNG\r\n\x1a\nIMG"),
            ],
            false,
        )
        .expect("build entity docx");
        let mut parsed = parse_docx(&docx).expect("parse entity docx");
        let txt = parsed.to_formatted_text();
        assert!(
            txt.contains(
                "ROXML_ENTITY_LONG_CANARY_4411 & \"ROXML_ENTITY_SECOND_PART_4422\" <tag> 'ok' АЯ\nLine2"
            ),
            "decoded text mismatch: {txt:?}"
        );
        assert!(txt.contains("Raw &amp; <literal> CDATA"));
        assert_eq!(parsed.images[0].name.as_str(), "secret_img.png");
        parsed.images[0].wipe();
        assert!(parsed.images[0].name.is_empty());
        assert!(parsed.images[0].bytes.is_empty());

        // Reject unknown custom entities and mismatched/deeply nested XML (`CR-003`).
        let bad_ent = "<w:document><w:body><w:p><w:t>&custom;</w:t></w:p></w:body></w:document>";
        assert!(matches!(
            parse_xml_hardened(bad_ent, "bad_ent.xml", &mut OfficeBudget::new()),
            Err(OfficeError::XmlParse { .. })
        ));
        let bad_close = "<w:document><w:body></w:document>";
        assert!(matches!(
            parse_xml_hardened(bad_close, "bad_close.xml", &mut OfficeBudget::new()),
            Err(OfficeError::XmlParse { .. })
        ));
        let mut deep = String::new();
        for _ in 0..300 {
            deep.push_str("<a>");
        }
        for _ in 0..300 {
            deep.push_str("</a>");
        }
        assert!(matches!(
            parse_xml_hardened(&deep, "deep.xml", &mut OfficeBudget::new()),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn kb06_r5_01_pptx_reordered_and_custom_slide_targets_and_attr_limit() {
        // (a) Reordered 2-slide PPTX: sldIdLst lists rId2 (slide2.xml) BEFORE rId1 (slide1.xml).
        let pres_reordered = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="257" r:id="rId2"/>
    <p:sldId id="256" r:id="rId1"/>
  </p:sldIdLst>
</p:presentation>"#;
        let rels_reordered = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>
</Relationships>"#;
        let slide_xml_1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp>
    <p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
    <p:txBody><a:p><a:r><a:t>SLIDE_ONE_SECOND_IN_ORDER</a:t></a:r></a:p></p:txBody>
  </p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let slide_xml_2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp>
    <p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
    <p:txBody><a:p><a:r><a:t>SLIDE_TWO_FIRST_IN_ORDER</a:t></a:r></a:p></p:txBody>
  </p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let reordered_pptx = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_reordered.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", rels_reordered.as_bytes()),
                ("ppt/slides/slide1.xml", slide_xml_1.as_bytes()),
                ("ppt/slides/slide2.xml", slide_xml_2.as_bytes()),
            ],
            true,
        )
        .expect("build reordered pptx");
        let pres = parse_pptx(&reordered_pptx).expect("parse reordered pptx");
        assert_eq!(pres.slides.len(), 2);
        assert_eq!(pres.slides[0].title.as_str(), "SLIDE_TWO_FIRST_IN_ORDER");
        assert_eq!(pres.slides[1].title.as_str(), "SLIDE_ONE_SECOND_IN_ORDER");

        // (b) Custom-named slide targets (`slides/custom_first_slide.xml` & `slides/custom_second_slide.xml`)
        //     with speaker notes & embedded image referenced in custom slide .rels.
        let rels_custom = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/custom_second_slide.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/custom_first_slide.xml"/>
</Relationships>"#;
        let custom_s1_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="../notesSlides/notesSlide_custom_1.xml"/>
  <Relationship Id="rId2" Target="../media/custom_chart_1.png"/>
</Relationships>"#;
        let custom_notes = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>CUSTOM_SLIDE_NOTES_OK</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#;
        let custom_pptx = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_reordered.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", rels_custom.as_bytes()),
                ("ppt/slides/custom_first_slide.xml", slide_xml_2.as_bytes()),
                ("ppt/slides/custom_second_slide.xml", slide_xml_1.as_bytes()),
                (
                    "ppt/slides/_rels/custom_first_slide.xml.rels",
                    custom_s1_rels.as_bytes(),
                ),
                (
                    "ppt/notesSlides/notesSlide_custom_1.xml",
                    custom_notes.as_bytes(),
                ),
                ("ppt/media/custom_chart_1.png", b"\x89PNG\r\n\x1a\nCUSTOM"),
            ],
            true,
        )
        .expect("build custom pptx");
        let pres_custom = parse_pptx(&custom_pptx).expect("parse custom pptx");
        assert_eq!(pres_custom.slides.len(), 2);
        assert_eq!(
            pres_custom.slides[0].title.as_str(),
            "SLIDE_TWO_FIRST_IN_ORDER"
        );
        assert_eq!(
            pres_custom.slides[0].notes.as_str(),
            "CUSTOM_SLIDE_NOTES_OK"
        );
        assert_eq!(pres_custom.slides[0].images.len(), 1);
        assert_eq!(
            pres_custom.slides[0].images[0].name.as_str(),
            "custom_chart_1.png"
        );
        assert_eq!(
            pres_custom.slides[1].title.as_str(),
            "SLIDE_ONE_SECOND_IN_ORDER"
        );

        // (c) XLSX `<sheet id="99" r:id="rId2"/>` prefers `r:id` over unqualified `id` with custom worksheet path.
        let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="CustomSheet" id="99" sheetId="1" r:id="rId2"/></sheets>
</workbook>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId2" Target="worksheets/custom_secret_sheet.xml"/>
</Relationships>"#;
        let ws_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>CUSTOM_XLSX_OK</t></is></c></row></sheetData>
</worksheet>"#;
        let custom_xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
                ("xl/worksheets/custom_secret_sheet.xml", ws_xml.as_bytes()),
            ],
            true,
        )
        .expect("build custom xlsx");
        let parsed_wb = parse_xlsx(&custom_xlsx).expect("parse custom xlsx");
        assert_eq!(parsed_wb.sheets.len(), 1);
        assert_eq!(parsed_wb.sheets[0].name.as_str(), "CustomSheet");
        assert_eq!(parsed_wb.sheets[0].rows[0][0].as_str(), "CUSTOM_XLSX_OK");

        // (d) CR-003 excessive attribute count bomb rejected cleanly with `ResourceLimitExceeded`.
        let mut attr_bomb = String::with_capacity((MAX_OFFICE_XML_ATTRS + 2) * 5 + 16);
        attr_bomb.push_str("<root");
        for _ in 0..=MAX_OFFICE_XML_ATTRS {
            attr_bomb.push_str(" a=\"\"");
        }
        attr_bomb.push_str("/>");
        let mut attr_budget = OfficeBudget::new();
        assert!(matches!(
            parse_xml_hardened(&attr_bomb, "attr_bomb.xml", &mut attr_budget),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn ext01_xlsx_shared_string_and_sparse_cell_bombs_fail_closed_before_oom() {
        // (a) Shared-string amplification bomb: 1 shared string of 1 MiB referenced 40 times
        //     exceeds MAX_OFFICE_TOTAL_TEXT_BYTES (32 MiB) -> ResourceLimitExceeded.
        let big_str = "A".repeat(1024 * 1024);
        let shared_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{big_str}</t></si></sst>"#
        );
        let mut rows_xml = String::new();
        for r in 1..=40 {
            rows_xml.push_str(&format!(
                r#"<row r="{r}"><c r="A{r}" t="s"><v>0</v></c></row>"#
            ));
        }
        let sheet1 = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows_xml}</sheetData></worksheet>"#
        );
        let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S1Dup" sheetId="2" r:id="rId1"/></sheets></workbook>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let bomb_xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
                ("xl/sharedStrings.xml", shared_xml.as_bytes()),
                ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
            ],
            false,
        )
        .expect("build shared bomb");
        assert!(matches!(
            parse_xlsx(&bomb_xlsx),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));

        // (b) Sparse-row cell padding bomb: 2100 rows each placing cell at col 256 (`IV`) = 537,600
        //     cells > MAX_XLSX_TOTAL_CELLS (500,000) -> ResourceLimitExceeded.
        let mut sparse_rows = String::new();
        for r in 1..=2100 {
            sparse_rows.push_str(&format!(r#"<row r="{r}"><c r="IV{r}"><v>1</v></c></row>"#));
        }
        let sparse_sheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sparse_rows}</sheetData></worksheet>"#
        );
        let sparse_xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
                ("xl/worksheets/sheet1.xml", sparse_sheet.as_bytes()),
            ],
            false,
        )
        .expect("build sparse bomb");
        assert!(matches!(
            parse_xlsx(&sparse_xlsx),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));

        // (c) Duplicate sheet target deduplication + nested `<si><si><t>` non-multiplicative parse.
        let nested_si = r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><si><si><t>ONCE</t></si></si></si></sst>"#;
        let simple_sheet = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>"#;
        let dedup_xlsx = build_zip_in_memory(
            &[
                ("xl/workbook.xml", wb_xml.as_bytes()),
                ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
                ("xl/sharedStrings.xml", nested_si.as_bytes()),
                ("xl/worksheets/sheet1.xml", simple_sheet.as_bytes()),
            ],
            true,
        )
        .expect("build dedup xlsx");
        let wb = parse_xlsx(&dedup_xlsx).expect("parse dedup xlsx");
        assert_eq!(
            wb.sheets.len(),
            1,
            "duplicate sheet target must be deduplicated"
        );
        assert_eq!(wb.sheets[0].rows[0][0].as_str(), "ONCE");
    }

    #[test]
    fn ext01_pptx_nested_tags_dedup_and_line_budget() {
        let pres_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId1"/>
  </p:sldIdLst>
</p:presentation>"#;
        let pres_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="slides/slide1.xml"/>
</Relationships>"#;
        let nested_slide = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:sp><p:sp><p:txBody><a:p><a:p><a:r><a:t>SINGLE_COPY</a:t></a:r></a:p></a:p></p:txBody></p:sp></p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
        let slide1_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="../media/dup.png"/>
  <Relationship Id="rId2" Target="../media/dup.png"/>
  <Relationship Id="rId3" Target="../media/missing_dangling.png"/>
</Relationships>"#;
        let pptx = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_xml.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
                ("ppt/slides/slide1.xml", nested_slide.as_bytes()),
                ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.as_bytes()),
                ("ppt/media/dup.png", b"\x89PNG\r\n\x1a\nOK"),
            ],
            true,
        )
        .expect("build nested pptx");
        let pres = parse_pptx(&pptx).expect("parse nested pptx");
        assert_eq!(
            pres.slides.len(),
            1,
            "duplicate slide target must be deduplicated"
        );
        assert_eq!(
            pres.slides[0].body_lines.len(),
            1,
            "nested <sp>/<p> must not multiply body lines"
        );
        assert_eq!(pres.slides[0].body_lines[0].as_str(), "SINGLE_COPY");
        assert_eq!(
            pres.slides[0].images.len(),
            1,
            "duplicate image target deduplicated and dangling .rels tolerated"
        );

        // Exceeding MAX_PPTX_LINES_PER_SLIDE fails closed with ResourceLimitExceeded.
        let mut many_p = String::new();
        for i in 0..=MAX_PPTX_LINES_PER_SLIDE {
            many_p.push_str(&format!("<a:p><a:r><a:t>L{i}</a:t></a:r></a:p>"));
        }
        let line_bomb_slide = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody>{many_p}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#
        );
        let line_bomb = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_xml.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
                ("ppt/slides/slide1.xml", line_bomb_slide.as_bytes()),
            ],
            true,
        )
        .expect("build line bomb pptx");
        assert!(matches!(
            parse_pptx(&line_bomb),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn ext10_embedded_media_crc_and_size_errors_propagate_fail_closed() {
        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Doc</w:t></w:r></w:p></w:body>
</w:document>"#;
        let marker = b"MEDIA_CORRUPT_TARGET_PAYLOAD";
        let mut docx = build_zip_in_memory(
            &[
                ("word/document.xml", doc_xml.as_bytes()),
                ("word/media/pic.png", marker),
            ],
            false,
        )
        .expect("build docx");
        let pos = docx
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("find marker");
        docx[pos] ^= 0xFF;
        assert!(
            matches!(
                parse_docx(&docx),
                Err(OfficeError::Zip(ZipError::CrcMismatch { .. }))
            ),
            "corrupted DOCX media CRC-32 must fail closed instead of being silently swallowed"
        );

        let pres_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
        let pres_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="slides/slide1.xml"/>
</Relationships>"#;
        let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>S1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;
        let slide1_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="../media/pic.png"/>
</Relationships>"#;
        let mut pptx = build_zip_in_memory(
            &[
                ("ppt/presentation.xml", pres_xml.as_bytes()),
                ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
                ("ppt/slides/slide1.xml", slide1.as_bytes()),
                ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.as_bytes()),
                ("ppt/media/pic.png", marker),
            ],
            false,
        )
        .expect("build pptx");
        let ppos = pptx
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("find pptx marker");
        pptx[ppos] ^= 0xFF;
        assert!(
            matches!(
                parse_pptx(&pptx),
                Err(OfficeError::Zip(ZipError::CrcMismatch { .. }))
            ),
            "corrupted PPTX media CRC-32 must fail closed instead of being silently swallowed"
        );

        // Oversized embedded image (> MAX_OFFICE_IMAGE_BYTES) fails closed with ResourceLimitExceeded.
        let huge_img = vec![0x42u8; MAX_OFFICE_IMAGE_BYTES + 1];
        let huge_docx = build_zip_in_memory(
            &[
                ("word/document.xml", doc_xml.as_bytes()),
                ("word/media/huge.png", &huge_img),
            ],
            false,
        )
        .expect("build huge docx");
        assert!(matches!(
            parse_docx(&huge_docx),
            Err(OfficeError::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn ext_final_01_pptx_500_slides_shared_notes_deduplicated_and_cumulative_xml_capped() {
        // (a) 500 slides all referencing ONE shared 256 KiB notesSlide1.xml (128 MiB if
        //     undeduplicated, exceeding 64 MiB cumulative XML budget). Deduplication parses
        //     notesSlide1.xml exactly once, completing fast without DoS amplification.
        let mut sld_ids = String::new();
        let mut pres_rels_entries = String::new();
        let mut zip_parts: Vec<(String, Vec<u8>)> = Vec::with_capacity(1005);

        let shared_note_pad = " ".repeat(256 * 1024);
        let shared_note_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>SHARED_NOTE_ONCE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>{shared_note_pad}</p:notes>"#
        );
        let slide_rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="../notesSlides/notesSlide1.xml"/></Relationships>"#;
        let tiny_slide = r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>S</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;

        for i in 1..=500usize {
            let _ = write!(sld_ids, r#"<p:sldId id="{}" r:id="rId{i}"/>"#, 255 + i);
            let _ = write!(
                pres_rels_entries,
                r#"<Relationship Id="rId{i}" Target="slides/slide{i}.xml"/>"#
            );
            zip_parts.push((
                format!("ppt/slides/slide{i}.xml"),
                tiny_slide.as_bytes().to_vec(),
            ));
            zip_parts.push((
                format!("ppt/slides/_rels/slide{i}.xml.rels"),
                slide_rels_xml.as_bytes().to_vec(),
            ));
        }
        let pres_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst>{sld_ids}</p:sldIdLst></p:presentation>"#
        );
        let pres_rels = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{pres_rels_entries}</Relationships>"#
        );
        zip_parts.push(("ppt/presentation.xml".to_owned(), pres_xml.into_bytes()));
        zip_parts.push((
            "ppt/_rels/presentation.xml.rels".to_owned(),
            pres_rels.into_bytes(),
        ));
        zip_parts.push((
            "ppt/notesSlides/notesSlide1.xml".to_owned(),
            shared_note_xml.into_bytes(),
        ));

        let refs: Vec<(&str, &[u8])> = zip_parts
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let pptx_bytes =
            build_zip_in_memory(&refs, true).expect("build 500-slide shared-notes pptx");
        let parsed = parse_pptx(&pptx_bytes).expect("shared notesSlide must deduplicate cleanly");
        assert_eq!(parsed.slides.len(), 500);
        assert_eq!(parsed.slides[0].notes.as_str(), "SHARED_NOTE_ONCE");
        assert!(
            parsed.slides[1..].iter().all(|s| s.notes.is_empty()),
            "shared notesSlide must only be parsed once"
        );

        // (b) Cumulative XML node budget (> 2,000,000 nodes across 5 distinct slides, each below
        //     the 500,000 per-part cap) MUST fail closed with ResourceLimitExceeded.
        let mut many_empty = String::with_capacity(410_000 * 4 + 256);
        many_empty.push_str(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld>"#,
        );
        for _ in 0..410_000usize {
            many_empty.push_str("<x/>");
        }
        many_empty.push_str("</p:cSld></p:sld>");
        let mut node_parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut node_ids = String::new();
        let mut node_rels = String::new();
        for i in 1..=5usize {
            let _ = write!(node_ids, r#"<p:sldId id="{}" r:id="rId{i}"/>"#, 255 + i);
            let _ = write!(
                node_rels,
                r#"<Relationship Id="rId{i}" Target="slides/slide{i}.xml"/>"#
            );
            node_parts.push((
                format!("ppt/slides/slide{i}.xml"),
                many_empty.as_bytes().to_vec(),
            ));
        }
        let node_pres = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst>{node_ids}</p:sldIdLst></p:presentation>"#
        );
        let node_pres_rels = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{node_rels}</Relationships>"#
        );
        node_parts.push(("ppt/presentation.xml".to_owned(), node_pres.into_bytes()));
        node_parts.push((
            "ppt/_rels/presentation.xml.rels".to_owned(),
            node_pres_rels.into_bytes(),
        ));
        let node_refs: Vec<(&str, &[u8])> = node_parts
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let node_bomb = build_zip_in_memory(&node_refs, false).expect("build cumulative node bomb");
        assert!(
            matches!(
                parse_pptx(&node_bomb),
                Err(OfficeError::ResourceLimitExceeded { .. })
            ),
            "5 slides x 410k XML nodes (> 2,000,000 cumulative) must fail closed"
        );

        // (c) Cumulative XML byte budget (> 64 MiB across 5 distinct 14 MiB XML slides, each below
        //     the 16 MiB per-part cap) MUST fail closed BEFORE decompressing the 5th slide.
        let mut big_slide = String::with_capacity(14 * 1024 * 1024 + 256);
        big_slide.push_str(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld>"#,
        );
        for _ in 0..(14 * 1024) {
            big_slide.push_str(&" ".repeat(1024));
        }
        big_slide.push_str("</p:cSld></p:sld>");
        let mut byte_parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut byte_ids = String::new();
        let mut byte_rels = String::new();
        for i in 1..=5usize {
            let _ = write!(byte_ids, r#"<p:sldId id="{}" r:id="rId{i}"/>"#, 255 + i);
            let _ = write!(
                byte_rels,
                r#"<Relationship Id="rId{i}" Target="slides/slide{i}.xml"/>"#
            );
            byte_parts.push((
                format!("ppt/slides/slide{i}.xml"),
                big_slide.as_bytes().to_vec(),
            ));
        }
        let byte_pres = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst>{byte_ids}</p:sldIdLst></p:presentation>"#
        );
        let byte_pres_rels = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{byte_rels}</Relationships>"#
        );
        byte_parts.push(("ppt/presentation.xml".to_owned(), byte_pres.into_bytes()));
        byte_parts.push((
            "ppt/_rels/presentation.xml.rels".to_owned(),
            byte_pres_rels.into_bytes(),
        ));
        let byte_refs: Vec<(&str, &[u8])> = byte_parts
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let byte_bomb = build_zip_in_memory(&byte_refs, false).expect("build cumulative byte bomb");
        assert!(
            matches!(
                parse_pptx(&byte_bomb),
                Err(OfficeError::ResourceLimitExceeded { .. })
            ),
            "5 slides x 14 MiB XML (> 64 MiB cumulative) must fail closed"
        );
    }

    #[test]
    fn kb_12_03_resolve_ooxml_path_canonicalizes_multi_slash_and_rooted_dot_segments() {
        for variant in [
            "/ppt/notesSlides/notesSlide1.xml",
            "//ppt/notesSlides/notesSlide1.xml",
            "///ppt/./foo/../notesSlides/notesSlide1.xml",
            "\\\\ppt\\\\notesSlides\\\\./notesSlide1.xml",
            "../notesSlides/notesSlide1.xml",
            ".././sub/../notesSlides/notesSlide1.xml",
        ] {
            let resolved = resolve_ooxml_path("ppt/slides", variant);
            assert_eq!(
                resolved.as_str(),
                "ppt/notesSlides/notesSlide1.xml",
                "variant {variant:?} must canonicalize to single dedup key"
            );
        }

        // End-to-end PPTX deduplication test across 4 alias variants for BOTH notes and images.
        let note_variants = [
            "/ppt/notesSlides/notesSlide1.xml",
            "//ppt/notesSlides/notesSlide1.xml",
            "///ppt/./foo/../notesSlides/notesSlide1.xml",
            "../notesSlides/notesSlide1.xml",
        ];
        let img_variants = [
            "/ppt/media/pic1.png",
            "//ppt/media/pic1.png",
            "///ppt/./bar/../media/pic1.png",
            "../media/pic1.png",
        ];
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut sld_ids = String::new();
        let mut pres_rels = String::new();
        let slide_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:r><a:t>S</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let note_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:r><a:t>CANONICAL_NOTE_ONCE</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#;
        let png_bytes = b"\x89PNG\r\n\x1a\nFAKE_DEDUP_PNG";

        for i in 0..note_variants.len() {
            let idx = i + 1;
            let _ = write!(sld_ids, r#"<p:sldId id="{}" r:id="rId{idx}"/>"#, 255 + idx);
            let _ = write!(
                pres_rels,
                r#"<Relationship Id="rId{idx}" Target="slides/slide{idx}.xml"/>"#
            );
            parts.push((format!("ppt/slides/slide{idx}.xml"), slide_xml.to_vec()));
            let rel = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="{}"/><Relationship Id="rId2" Target="{}"/></Relationships>"#,
                note_variants[i], img_variants[i]
            );
            parts.push((
                format!("ppt/slides/_rels/slide{idx}.xml.rels"),
                rel.into_bytes(),
            ));
        }
        let pres_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst>{sld_ids}</p:sldIdLst></p:presentation>"#
        );
        let pres_rels_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{pres_rels}</Relationships>"#
        );
        parts.push(("ppt/presentation.xml".to_owned(), pres_xml.into_bytes()));
        parts.push((
            "ppt/_rels/presentation.xml.rels".to_owned(),
            pres_rels_xml.into_bytes(),
        ));
        parts.push((
            "ppt/notesSlides/notesSlide1.xml".to_owned(),
            note_xml.to_vec(),
        ));
        parts.push(("ppt/media/pic1.png".to_owned(), png_bytes.to_vec()));
        let refs: Vec<(&str, &[u8])> = parts
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let raw = build_zip_in_memory(&refs, true).expect("build pptx");

        let parsed = parse_pptx(&raw).expect("parse pptx");
        assert_eq!(parsed.slides.len(), 4);
        assert_eq!(parsed.slides[0].notes.as_str(), "CANONICAL_NOTE_ONCE");
        assert_eq!(parsed.slides[0].images.len(), 1);
        assert!(
            parsed.slides[1..].iter().all(|s| s.notes.is_empty()),
            "all aliased notesSlide paths must deduplicate to a single parse"
        );
        assert!(
            parsed.slides[1..].iter().all(|s| s.images.is_empty()),
            "all aliased media image paths must deduplicate to a single load"
        );
    }

    #[test]
    fn crt9_l14_plural_bytes_ru_forms_and_image_caption_formatting() {
        let cases = [
            (0usize, "байт"),
            (1, "байт"),
            (2, "байта"),
            (4, "байта"),
            (5, "байт"),
            (11, "байт"),
            (14, "байт"),
            (21, "байт"),
            (22, "байта"),
            (1024, "байта"),
        ];
        for (n, expected) in cases {
            assert_eq!(
                plural_bytes_ru(n),
                expected,
                "CRT9-L14 plural_bytes_ru({n}) mismatch"
            );
        }
        let doc = DocxDocument {
            blocks: Vec::new(),
            images: vec![EmbeddedImage {
                name: Zeroizing::new(String::from("pic.png")),
                bytes: Zeroizing::new(vec![0u8; 2]),
            }],
        };
        let txt = doc.to_formatted_text();
        assert!(
            txt.contains("(2 байта)"),
            "CRT9-L14 DOCX image caption must use Russian plural: {}",
            txt.as_str()
        );
        let slide = PptxSlide {
            index: 0,
            title: Zeroizing::new(String::from("Заголовок")),
            body_lines: Vec::new(),
            notes: Zeroizing::new(String::new()),
            images: vec![EmbeddedImage {
                name: Zeroizing::new(String::from("slide.png")),
                bytes: Zeroizing::new(vec![0u8; 1024]),
            }],
        };
        let slide_txt = slide.to_formatted_text(1);
        assert!(
            slide_txt.contains("(1024 байта)"),
            "CRT9-L14 PPTX image caption must use Russian plural: {}",
            slide_txt.as_str()
        );
    }
}
