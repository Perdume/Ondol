//! The window of Ondol Drop (docs/CONTRACT_V5.md, section 7). It draws pixels that others have checked, tells what is
//! let go over it, and does nothing else: it opens no file and starts no program.
//!
//! The controls are those that Windows has itself, so that the keyboard, screen readers and the user's own colours work
//! as everywhere. Only the page is drawn here.
//!
//! Everything runs in one thread. A call to Windows may call `procedure` again before it comes back. So the state is in
//! cells, and nothing is borrowed during such a call.
#![cfg(windows)]

use ondol_win32::*;
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// What a window can show.
pub trait Page: Send + Sync {
    /// Neither side is 0.
    fn size(&self) -> (u32, u32);
    /// Blue, green, red and nothing, in lines from the top.
    fn pixels(&self) -> Vec<u8>;
}

pub enum Leaf {
    Page(Arc<dyn Page>),
    /// It cannot be shown.
    Lost,
}

/// What the title says. The names are those of files.
#[derive(Default)]
pub enum Title {
    #[default]
    Preparing,
    Waiting,
    Opening(String),
    Pages(String),
    /// Of something that has no pages.
    List(String),
    Blocked(String),
    Refused(String),
    /// There is no place to open files in.
    Broken,
    Raised,
}

/// What is to be seen.
#[derive(Default)]
pub struct View {
    pub title: Title,
    /// Instead of a page, if there is none.
    pub text: String,
    /// Beside the page.
    pub notes: String,
    /// Below it.
    pub status: String,
    /// How many pages there are going to be.
    pub total: usize,
    /// Those that have come.
    pub leaves: Vec<Leaf>,
    /// Another number for every file.
    pub file: u64,
}

/// Where the window finds what it has to show. It may be changed by any thread.
#[derive(Default)]
pub struct Desk {
    view: Mutex<View>,
    window: AtomicIsize,
}

impl Desk {
    pub fn change(&self, f: impl FnOnce(&mut View)) {
        self.look(f);
        let w = self.window.load(Ordering::SeqCst);
        if w != 0 {
            // SAFETY: this fails if the window is gone.
            unsafe { PostMessageW(w as HWND, NEWS, 0, 0) };
        }
    }

    fn look<T>(&self, f: impl FnOnce(&mut View) -> T) -> T {
        f(&mut self.view.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What the user wants.
pub enum Wish {
    /// The first of the files, and how many others there were.
    Open(PathBuf, usize),
    /// Something was let go that is no file.
    OpenNothing,
    Save,
}

const NAME: &str = "Ondol Drop";
/// There is something new on the desk.
const NEWS: u32 = WM_APP as u32 + 1;

const BACK: usize = 101;
const FORWARD: usize = 102;
const SAVE: usize = 103;

/// Text with a zero at its end. Behind one in the middle nothing is seen.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A control, or the window itself, with the text that it has.
struct Control {
    window: HWND,
    text: RefCell<String>,
}

impl Control {
    fn new(parent: HWND, class: &str, text: &str, style: i32, id: usize) -> Control {
        let (name, words) = (wide(class), wide(text));
        // SAFETY: two texts that end with zeros. What is the menu of a window is the number of a control.
        let window = unsafe {
            CreateWindowExW(
                0,
                name.as_ptr(),
                words.as_ptr(),
                (WS_CHILD | WS_VISIBLE | style) as u32,
                0,
                0,
                0,
                0,
                parent,
                id as HMENU,
                GetModuleHandleW(null()),
                null_mut(),
            )
        };
        Control { window, text: RefCell::new(text.into()) }
    }

    /// The same text once more would make it blink, and forget how far somebody has read.
    fn say(&self, text: &str) {
        if self.text.replace(text.into()) != text {
            let text = wide(text);
            // SAFETY: a text that ends with a zero, and is copied.
            unsafe { SetWindowTextW(self.window, text.as_ptr()) };
        }
    }

    fn place(&self, x: i32, y: i32, width: i32, height: i32) {
        // SAFETY: a window of this thread.
        unsafe { SetWindowPos(self.window, null_mut(), x, y, width.max(0), height.max(0), (SWP_NOZORDER | SWP_NOACTIVATE) as u32) };
    }

    fn enable(&self, on: bool) {
        // SAFETY: a window of this thread.
        unsafe { EnableWindow(self.window, on.into()) };
    }
}

/// The page that is shown.
struct Drawn {
    file: u64,
    number: usize,
    size: (u32, u32),
    pixels: Vec<u8>,
}

struct Ui {
    window: Control,
    back: Control,
    number: Control,
    forward: Control,
    notes: Control,
    save: Control,
    status: Control,
    font: Cell<HGDIOBJ>,
    /// Pixels for 96 units.
    dpi: Cell<i32>,
    /// Where the page is.
    area: Cell<RECT>,
    /// Which page of which file.
    page: Cell<usize>,
    file: Cell<u64>,
    drawn: RefCell<Option<Drawn>>,
    desk: Arc<Desk>,
    wish: Box<dyn Fn(Wish)>,
}

/// Opens the window, and comes back when it is closed.
pub fn run(desk: Arc<Desk>, wish: impl Fn(Wish) + 'static) -> io::Result<()> {
    // SAFETY: a number. Where this is not known, everything is a little blurred.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let window = create()?;
    let ui = Ui::new(window, desk, Box::new(wish));
    // SAFETY: `ui` stays where it is until `messages` comes back, and then the window is gone.
    unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, (&raw const ui) as isize) };
    ui.window.place_new(ui.px(900), ui.px(720));
    ui.arrange();
    ui.desk.window.store(window as isize, Ordering::SeqCst);
    ui.refresh();
    // SAFETY: a window of this thread.
    unsafe {
        DragAcceptFiles(window, 1);
        ShowWindow(window, SW_SHOWNORMAL);
        UpdateWindow(window);
        SetFocus(window);
    }
    let r = messages(&ui);
    ui.desk.window.store(0, Ordering::SeqCst);
    r
}

fn create() -> io::Result<HWND> {
    let (class, title) = (wide("OndolDrop"), wide(NAME));
    // SAFETY: the texts end with zeros and live until the calls are over. The class has a function that is always there,
    // and things that belong to Windows.
    let window = unsafe {
        let program = GetModuleHandleW(null());
        let c = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: (CS_HREDRAW | CS_VREDRAW) as u32,
            lpfnWndProc: Some(procedure),
            hInstance: program,
            hIcon: LoadIconW(null_mut(), IDI_APPLICATION),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: GetSysColorBrush(COLOR_3DFACE),
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        if RegisterClassExW(&c) == 0 {
            return Err(io::Error::last_os_error());
        }
        let style = (WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN) as u32;
        let any = CW_USEDEFAULT;
        CreateWindowExW(0, class.as_ptr(), title.as_ptr(), style, any, any, any, any, null_mut(), null_mut(), program, null_mut())
    };
    if window.is_null() { Err(io::Error::last_os_error()) } else { Ok(window) }
}

unsafe extern "system" fn procedure(window: HWND, message: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    // SAFETY: `run` puts the address of something there that stays as long as the window. Before that it is null. Nobody
    // has it for himself alone.
    let ui = unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Ui).as_ref() };
    if let Some(r) = ui.and_then(|ui| ui.hear(message, a, b)) {
        return r;
    }
    // SAFETY: what this function was called with.
    unsafe { DefWindowProcW(window, message, a, b) }
}

fn messages(ui: &Ui) -> io::Result<()> {
    let mut m = MSG::default();
    loop {
        // SAFETY: a place for a message.
        match unsafe { GetMessageW(&mut m, null_mut(), 0, 0) } {
            0 => return Ok(()),
            -1 => return Err(io::Error::last_os_error()),
            _ if m.message == WM_KEYDOWN as u32 && ui.key(m.wParam as i32) => {}
            // SAFETY: a message that has just come.
            _ => unsafe {
                if IsDialogMessageW(ui.window.window, &mut m) == 0 {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            },
        }
    }
}

/// The first path in a list, and how many others there are.
///
/// # Safety
/// `list` is such a list, or null.
unsafe fn files(list: HDROP) -> Option<(PathBuf, usize)> {
    // SAFETY: by this function's contract. There is room for as many characters as is said, which is what it has asked for,
    // with the zero at the end.
    unsafe {
        let count = DragQueryFileW(list, u32::MAX, null_mut(), 0) as usize;
        let mut b = vec![0u16; if count > 0 { DragQueryFileW(list, 0, null_mut(), 0) as usize + 1 } else { 1 }];
        let len = DragQueryFileW(list, 0, b.as_mut_ptr(), b.len() as u32) as usize;
        (count > 0 && len > 0).then(|| (OsString::from_wide(&b[..len]).into(), count - 1))
    }
}

impl Control {
    /// The size of the whole window.
    fn place_new(&self, width: i32, height: i32) {
        // SAFETY: a window of this thread.
        unsafe { SetWindowPos(self.window, null_mut(), 0, 0, width, height, (SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE) as u32) };
    }
}

impl Ui {
    fn new(window: HWND, desk: Arc<Desk>, wish: Box<dyn Fn(Wish)>) -> Ui {
        // The Tab key goes through them in this order.
        let button = |id, text| Control::new(window, "BUTTON", text, WS_TABSTOP | BS_PUSHBUTTON, id);
        let words = |style| Control::new(window, "STATIC", "", SS_NOPREFIX | style, 0);
        // SAFETY: a window of this thread.
        let dpi = unsafe { GetDpiForWindow(window) };
        let ui = Ui {
            window: Control { window, text: RefCell::new(NAME.into()) },
            back: button(BACK, "◀ 앞쪽"),
            number: words(SS_CENTER),
            forward: button(FORWARD, "다음 쪽 ▶"),
            save: button(SAVE, "안전 파일로 저장(PDF/PNG)"),
            notes: Control::new(window, "EDIT", "", WS_TABSTOP | WS_VSCROLL | WS_BORDER | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 0),
            status: words(0),
            font: Cell::new(null_mut()),
            dpi: Cell::new(if dpi == 0 { 96 } else { dpi as i32 }),
            area: Cell::default(),
            page: Cell::new(0),
            file: Cell::new(0),
            drawn: RefCell::new(None),
            desk,
            wish,
        };
        ui.choose_font();
        ui
    }

    fn px(&self, units: i32) -> i32 {
        units * self.dpi.get() / 96
    }

    /// The one that Windows uses for its own messages.
    fn choose_font(&self) {
        let mut m = NONCLIENTMETRICSW { cbSize: size_of::<NONCLIENTMETRICSW>() as u32, ..Default::default() };
        // SAFETY: the structure that this question wants, with its size.
        let font = unsafe {
            if SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS as u32, m.cbSize, (&raw mut m).cast(), 0, self.dpi.get() as u32) == 0 {
                return;
            }
            CreateFontIndirectW(&m.lfMessageFont) as HGDIOBJ
        };
        for c in [&self.back, &self.number, &self.forward, &self.save, &self.notes, &self.status] {
            // SAFETY: a window of this thread and a font that stays until it has another one.
            unsafe { SendMessageW(c.window, WM_SETFONT as u32, font as usize, 1) };
        }
        let old = self.font.replace(font);
        // SAFETY: nobody uses it any more. For null this does nothing.
        unsafe { DeleteObject(old) };
    }

    /// Puts everything where it belongs.
    fn arrange(&self) {
        let mut r = RECT::default();
        // SAFETY: a place for four numbers.
        unsafe { GetClientRect(self.window.window, &mut r) };
        let (width, height, gap, row) = (r.right, r.bottom, self.px(10), self.px(32));
        let has_notes = !self.notes.text.borrow().is_empty();
        let side = if has_notes { (width / 3).clamp(self.px(200), self.px(420)) } else { 0 };
        let status = self.px(20);
        self.status.place(gap, height - gap - status, width - 2 * gap, status);
        let buttons = height - 2 * gap - status - row;
        let bottom = buttons - gap;
        let (turn, save) = (self.px(100), self.px(230));
        self.back.place(gap, buttons, turn, row);
        self.number.place(gap + turn, buttons + self.px(7), self.px(100), row - self.px(7));
        self.forward.place(gap + turn + self.px(100), buttons, turn, row);
        self.save.place(width - gap - save, buttons, save, row);
        self.notes.place(width - gap - side, gap, side, bottom - gap);
        // SAFETY: a window of this thread.
        unsafe { ShowWindow(self.notes.window, if has_notes { SW_SHOWNA } else { SW_HIDE }) };
        self.area.set(RECT { left: gap, top: gap, right: width - gap - if has_notes { side + gap } else { 0 }, bottom });
        self.draw_again(true);
    }

    fn draw_again(&self, all: bool) {
        let area = self.area.get();
        // SAFETY: a window of this thread, and a place in it, or null for all of it.
        unsafe { InvalidateRect(self.window.window, if all { null() } else { &area }, all.into()) };
    }

    /// Shows what is on the desk now.
    fn refresh(&self) {
        let (title, notes, status, total, file, can_save) = self.desk.look(|v| {
            let page = if v.file == self.file.get() { self.page.get() } else { 0 };
            let title = match &v.title {
                Title::Preparing => format!("{NAME} - 준비 중"),
                Title::Waiting => NAME.into(),
                Title::Opening(name) => format!("{NAME} - 여는 중 - {name}"),
                Title::Pages(name) => format!("{NAME} - {}/{} - {name}", page + 1, v.total),
                Title::List(name) => format!("{NAME} - 목록 - {name}"),
                Title::Blocked(name) => format!("{NAME} - 막음 - {name}"),
                Title::Refused(name) => format!("{NAME} - 열 수 없음 - {name}"),
                Title::Broken => format!("{NAME} - 켤 수 없음"),
                Title::Raised => format!("{NAME} - 관리자 권한"),
            };
            (title, v.notes.replace('\n', "\r\n"), v.status.clone(), v.total, v.file, matches!(v.title, Title::Pages(_)))
        });
        if self.file.replace(file) != file {
            self.page.set(0);
        }
        let page = self.page.get();
        let had_notes = !self.notes.text.borrow().is_empty();
        self.notes.say(&notes);
        self.status.say(&status);
        self.number.say(&if total > 0 { format!("{} / {total}", page + 1) } else { String::new() });
        let able = [(&self.back, page > 0), (&self.forward, page + 1 < total), (&self.save, can_save)];
        // SAFETY: windows of this thread.
        let focus = unsafe { GetFocus() };
        for (button, on) in able {
            button.enable(on);
        }
        if able.iter().any(|(b, on)| !on && b.window == focus) || had_notes && notes.is_empty() && focus == self.notes.window {
            // A key that is pressed there would come to nobody.
            // SAFETY: as above.
            unsafe { SetFocus(self.window.window) };
        }
        if had_notes == notes.is_empty() {
            self.arrange();
        }
        // Whoever reads the title finds everything else as it says.
        self.window.say(&title);
        self.draw_again(false);
    }

    fn turn(&self, forward: bool) {
        let total = self.desk.look(|v| if v.file == self.file.get() { v.total } else { 0 });
        let page = self.page.get();
        match forward {
            true if page + 1 < total => self.page.set(page + 1),
            false if page > 0 => self.page.set(page - 1),
            _ => return,
        }
        self.refresh();
    }

    fn open(&self, files: Option<(PathBuf, usize)>) {
        (self.wish)(files.map_or(Wish::OpenNothing, |(first, others)| Wish::Open(first, others)));
    }

    /// Keys that mean the same wherever they are pressed. False if it is not one of them.
    fn key(&self, key: i32) -> bool {
        // SAFETY: no memory is touched.
        let (focus, control) = unsafe { (GetFocus(), GetKeyState(VK_CONTROL) < 0) };
        match key {
            VK_RIGHT => self.turn(true),
            VK_LEFT => self.turn(false),
            VK_NEXT if focus != self.notes.window => self.turn(true),
            VK_PRIOR if focus != self.notes.window => self.turn(false),
            VK_RETURN if [&self.back, &self.forward, &self.save].iter().any(|b| b.window == focus) => {
                // SAFETY: a button of this thread.
                unsafe { SendMessageW(focus, BM_CLICK as u32, 0, 0) };
            }
            k if control && k == i32::from(b'V') => self.open(self.copied()),
            _ => return false,
        }
        true
    }

    /// The files that somebody has copied, in the Explorer for example.
    fn copied(&self) -> Option<(PathBuf, usize)> {
        // SAFETY: what the clipboard gives belongs to it, and is there until it is closed. For a list of files it is a list
        // of files.
        unsafe {
            if OpenClipboard(self.window.window) == 0 {
                return None;
            }
            let r = files(GetClipboardData(CF_HDROP as u32) as HDROP);
            CloseClipboard();
            r
        }
    }

    /// None if Windows is to do what it does for every window.
    fn hear(&self, message: u32, a: WPARAM, b: LPARAM) -> Option<LRESULT> {
        match message as i32 {
            WM_DROPFILES => {
                // SAFETY: the list that comes with this message. It is given back once.
                let list = unsafe {
                    let list = files(a as HDROP);
                    DragFinish(a as HDROP);
                    list
                };
                self.open(list);
            }
            WM_COMMAND => match a & 0xffff {
                BACK => self.turn(false),
                FORWARD => self.turn(true),
                SAVE => (self.wish)(Wish::Save),
                _ => return None,
            },
            WM_SIZE => self.arrange(),
            WM_GETMINMAXINFO => {
                // SAFETY: the structure that comes with this message, and which is there to be changed.
                unsafe { (*(b as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: self.px(620), y: self.px(400) } };
            }
            WM_DPICHANGED => {
                self.dpi.set((a & 0xffff) as i32);
                self.choose_font();
                // SAFETY: the place that comes with this message, where Windows would like to have the window.
                unsafe {
                    let r = *(b as *const RECT);
                    SetWindowPos(self.window.window, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, (SWP_NOZORDER | SWP_NOACTIVATE) as u32);
                }
                self.arrange();
            }
            WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => {
                // Maybe other letters or other colours.
                self.choose_font();
                self.draw_again(true);
                return None;
            }
            WM_PAINT => {
                let mut p = PAINTSTRUCT::default();
                // SAFETY: the two calls that this message wants.
                unsafe {
                    let dc = BeginPaint(self.window.window, &mut p);
                    self.draw(dc);
                    EndPaint(self.window.window, &p);
                }
            }
            WM_PRINTCLIENT => self.draw(a as HDC),
            // SAFETY: a number.
            WM_DESTROY => unsafe { PostQuitMessage(0) },
            _ if message == NEWS => self.refresh(),
            _ => return None,
        }
        Some(0)
    }

    /// The page, or what is to be read instead of it.
    fn draw(&self, dc: HDC) {
        let area = self.area.get();
        let room = (area.right - area.left - 2, area.bottom - area.top - 2);
        if room.0 < 8 || room.1 < 8 {
            return;
        }
        let (file, number) = (self.file.get(), self.page.get());
        let has_it = |d: &Option<Drawn>| d.as_ref().is_some_and(|d| (d.file, d.number) == (file, number));
        if !has_it(&self.drawn.borrow()) {
            let found = self.desk.look(|v| match v.leaves.get(number) {
                _ if v.file != file => Err(String::new()),
                Some(Leaf::Page(p)) => Ok(p.clone()),
                Some(Leaf::Lost) => Err("이 쪽은 보여 줄 수 없습니다. 사본에도 없습니다.".into()),
                None if v.total > 0 => Err("이 쪽은 아직 여는 중입니다.".into()),
                None => Err(v.text.clone()),
            });
            match found {
                Ok(p) => *self.drawn.borrow_mut() = Some(Drawn { file, number, size: p.size(), pixels: p.pixels() }),
                Err(text) => {
                    *self.drawn.borrow_mut() = None;
                    return self.write(dc, &area, &text);
                }
            }
        }
        if let Some(d) = &*self.drawn.borrow() {
            // As large as there is room, but not larger than it is.
            let (w, h) = (d.size.0 as f64, d.size.1 as f64);
            let scale = (room.0 as f64 / w).min(room.1 as f64 / h).min(1.0);
            let (w, h) = (((w * scale) as i32).max(1), ((h * scale) as i32).max(1));
            let (x, y) = (area.left + 1 + (room.0 - w) / 2, area.top + 1 + (room.1 - h) / 2);
            let page = RECT { left: x, top: y, right: x + w, bottom: y + h };
            // Around it, so that it does not blink.
            for r in [
                RECT { bottom: page.top, ..area },
                RECT { top: page.bottom, ..area },
                RECT { top: page.top, bottom: page.bottom, right: page.left, ..area },
                RECT { top: page.top, bottom: page.bottom, left: page.right, ..area },
            ] {
                // SAFETY: a brush that belongs to Windows.
                unsafe { FillRect(dc, &r, GetSysColorBrush(COLOR_APPWORKSPACE)) };
            }
            draw_page(dc, &page, d.size, &d.pixels);
        }
    }

    /// Words in the middle.
    fn write(&self, dc: HDC, area: &RECT, text: &str) {
        let mut text = wide(text);
        let edge = self.px(30);
        let mut r = RECT { left: area.left + edge, right: area.right - edge, ..*area };
        let how = DT_CENTER | DT_WORDBREAK | DT_NOPREFIX;
        // SAFETY: a text that ends with a zero, brushes that belong to Windows, and a font that stays until it has been put
        // back.
        unsafe {
            FillRect(dc, area, GetSysColorBrush(COLOR_WINDOW));
            FrameRect(dc, area, GetSysColorBrush(COLOR_GRAYTEXT));
            let old = SelectObject(dc, self.font.get());
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
            let mut size = r;
            let height = DrawTextW(dc, text.as_mut_ptr(), -1, &mut size, (how | DT_CALCRECT) as u32);
            r.top += ((area.bottom - area.top - height) / 2).max(edge / 2);
            DrawTextW(dc, text.as_mut_ptr(), -1, &mut r, how as u32);
            SelectObject(dc, old);
        }
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        // SAFETY: the window and its controls are gone.
        unsafe { DeleteObject(self.font.get()) };
    }
}

fn draw_page(dc: HDC, to: &RECT, (width, height): (u32, u32), pixels: &[u8]) {
    assert!(pixels.len() as u64 >= width as u64 * height as u64 * 4);
    let mut info = BITMAPINFO::default();
    info.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        // The first line is the one at the top.
        biHeight: -(height as i32),
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB as u32,
        ..Default::default()
    };
    // SAFETY: there are as many pixels as the header says.
    unsafe {
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, null_mut());
        StretchDIBits(
            dc,
            to.left,
            to.top,
            to.right - to.left,
            to.bottom - to.top,
            0,
            0,
            width as i32,
            height as i32,
            pixels.as_ptr().cast(),
            &info,
            DIB_RGB_COLORS as u32,
            SRCCOPY as u32,
        );
    }
}
