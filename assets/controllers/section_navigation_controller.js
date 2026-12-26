import { Controller } from '@hotwired/stimulus';

export default class extends Controller {
    connect() {
        this._sections = Array.from(this.element.querySelectorAll('[data-section-navigation-link]'))
            .map((link) => ({
                link,
                target: document.getElementById(link.hash.slice(1)),
            }))
            .filter(({ target }) => target?.hasAttribute('data-section-navigation-section'));

        if (!this._sections.length || typeof window.IntersectionObserver !== 'function') {
            return;
        }

        const mobileBreakpoint = Number(this.element.dataset.sidebarMobileBreakpointValue || 768);
        this._desktopQuery = window.matchMedia(`(min-width: ${mobileBreakpoint}px)`);
        this._onBreakpointChange = () => this._observeSections();
        this._onScroll = () => this._updateActiveSection();
        this._onHashChange = () => this._updateActiveFromHash();
        this._desktopQuery.addEventListener('change', this._onBreakpointChange);
        window.addEventListener('hashchange', this._onHashChange);
        this._observeSections();
        this._updateActiveFromHash();
    }

    disconnect() {
        this._observer?.disconnect();
        this._scrollTarget?.removeEventListener('scroll', this._onScroll);
        this._desktopQuery?.removeEventListener('change', this._onBreakpointChange);
        window.removeEventListener('hashchange', this._onHashChange);
    }

    _observeSections() {
        this._observer?.disconnect();
        this._scrollTarget?.removeEventListener('scroll', this._onScroll);
        this._scrollRoot = this._desktopQuery.matches
            ? this.element.querySelector('[data-section-navigation-scroll-root]')
            : null;
        this._scrollTarget = this._scrollRoot ?? window;
        this._scrollTarget.addEventListener('scroll', this._onScroll, { passive: true });

        const rootHeight = this._scrollRoot?.clientHeight ?? window.innerHeight;
        this._observer = new IntersectionObserver(() => this._updateActiveSection(), {
            root: this._scrollRoot,
            rootMargin: `${-Math.round(rootHeight * 0.2)}px 0px ${-Math.round(rootHeight * 0.7)}px 0px`,
            threshold: 0,
        });
        this._sections.forEach(({ target }) => this._observer.observe(target));
        this._updateActiveSection();
    }

    _updateActiveFromHash() {
        const sectionId = window.location.hash.slice(1);
        const section = this._sections.find(({ target }) => target.id === sectionId);
        if (section) {
            this._setActiveSection(section);

            return;
        }

        this._updateActiveSection();
    }

    _updateActiveSection() {
        const scrollElement = this._scrollRoot ?? document.scrollingElement;
        const atScrollEnd = scrollElement
            && scrollElement.scrollHeight > scrollElement.clientHeight + 1
            && scrollElement.scrollTop + scrollElement.clientHeight >= scrollElement.scrollHeight - 1;

        if (atScrollEnd) {
            this._setActiveSection(this._sections[this._sections.length - 1]);

            return;
        }

        const rootTop = this._scrollRoot?.getBoundingClientRect().top ?? 0;
        const readingLine = rootTop + (this._scrollRoot?.clientHeight ?? window.innerHeight) * 0.25;
        let activeSection = this._sections[0];

        for (const section of this._sections) {
            if (section.target.getBoundingClientRect().top > readingLine) {
                break;
            }
            activeSection = section;
        }

        this._setActiveSection(activeSection);
    }

    _setActiveSection(activeSection) {
        this._sections.forEach(({ link, target }) => {
            if (target === activeSection.target) {
                link.setAttribute('aria-current', 'location');
            } else {
                link.removeAttribute('aria-current');
            }
        });
    }
}